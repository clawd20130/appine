# Firefox Wayland GUI Performance Investigation

> **Date**: 2026-12-15
> **Branch / Revision**: `gui` baseline `ac392ed7` (includes `5c5ec746`: zero-copy `wl_shm`, multi-rect damage upload, `eglSwapInterval(0)`, visible-only `on_vsync`); post-Wave 1+2 re-measurement at `6c2037fc`; post-Wave 3 (#7) landed in `ca867e02`; Wave 4 startup call-graph profiling at `ca867e02` (`ecf685fc`); Wave 4 #8 landed in `0c910c0f`; Wave 4 #9 landed in `df62dd86`; Wave 4 #10 landed in `709bd83d`; Wave 4 #11 landed in `1195f1fd`; post-Wave 4 full-scenario re-measurement and unbiased call-graph profiling at `1195f1fd` (`abb750b8`); Wave 5a (#12) landed in `4d14fc94`; Wave 5b (#13) landed in `828bfe94`; Wave 6 (#14) landed in `8de989ff`; Wave 7 (#15, 7a+7b+7c) landed in `80b4f0bd`; post-Wave 7 profiling (`5921ac67`); Wave 8 (#16, Route 1 startup background prewarm) landed in `809b9d41`; Wave 9 (#17, Direction A: general Tier 1 codegen optimizations 9b+9c+9d+9e) landed in `1e4bc467`
> **Guest Workload**: Alpine 3.24 `aarch64`, Mozilla Firefox `160.0-r0` (`MOZ_ENABLE_WAYLAND=1`, `GDK_BACKEND=wayland`, Software WebRender over `wl_shm`)
> **Virtual Output**: `1080x2340` physical, `2.0x` scale (`scale_120 = 240`, `540x1170` logical), 60 Hz VSync
> **Goal**: Locate real runtime bottlenecks across startup, animation, scrolling, and typing to plan Pareto improvements with no regressions in visual sharpness, correctness, or non-GUI workloads.

---

## Executive Summary

We profiled Firefox 160.0 across six interactive scenarios on two testbeds: a headless ARM64 Linux harness connecting both **Native Alpine** and **Appine Tier 1** to the same `appine-wayland` compositor, and an **Android arm64 emulator** (`Pixel_4a_API_34`, host Metal/GLES 3.0) running `DisplayActivity` and `appine-gles`. After Waves 1–2 landed (`6c2037fc`), Wave 3 (#7, `ca867e02`), Wave 4 (#8–#11, `1195f1fd`), Wave 5 (#12–#13, `4d14fc94` / `828bfe94`), Wave 6 (#14, `8de989ff`), Wave 7 (#15, `80b4f0bd`), Wave 8 (#16, `809b9d41`), and Wave 9 (#17, `1e4bc467`, Direction A Tier 1 codegen), we re-measured on VM-local ext4 (clean `--release --no-default-features` builds, alternating uninstrumented A/B passes) and collected unbiased `perf` profiles.

| Scenario | Native ARM64 (ext4) | Baseline `ac392ed7` (`/work` virtiofs) | Post-Wave 3 #7 `ca867e02` (`/ltp` ext4) | Post-Wave 4 #8–#11 `1195f1fd` (`/ltp` ext4) | Post-Wave 5–6 #12–#14 `8de989ff` (`/ltp` ext4) | Post-Wave 7 #15 `80b4f0bd` (`/ltp` ext4) | Post-Wave 8 #16 `809b9d41` (`/ltp` ext4) | Post-Wave 9 #17 `1e4bc467` (`/ltp` ext4) | Remaining Gap & Primary Cause |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| **Cold startup** (`PHASE:READY`) | **0.78 s** (window 0.63 s) | 4.69–4.82 s (window 3.6–3.8 s) | 2.80 s warm `.dbt` / 3.11 s empty `.dbt` (window 2.30–2.52 s) | 2.56–2.68 s warm `.dbt` / 3.26 s empty `.dbt` | **2.34 s** warm `.dbt` (window **1.86 s**, Wave 5a `4d14fc94`)\*\*\*\* | **1.99 s** empty `.dbt` (`window 1.62 s`, converged in 1 pass) | **2.62 s** empty `.dbt` regen (converged in 1 pass; warm `.dbt` shares Route 1 speedup) | *(warm `.dbt` shares Wave 9 codegen & `-20 MiB` cache)* | **~2.5–3.0x** — translated guest execution, first-run profile setup |
| **Warm startup** (`PHASE:READY`) | **0.56 s** (window 0.47 s) | 3.25–3.40 s (window 2.2–2.6 s) | 1.89–1.98 s (window 1.53–1.62 s) | 1.62–1.68 s (mean 1.64 s, window 1.29–1.33 s) | **1.42–1.45 s** (4x A/B mean **1.438 s**, window **1.152 s**, `0/4` flushes) | **1.42–1.45 s** (6x A/B med **1.436 s**, window **1.142 s**, `0/6` flushes) | **1.23–1.32 s** (6x A/B med **1.269 s** [-11.6%], window **1.035 s** [-9.3%], `0/6` flushes, `RssAnon 366 MiB`) | **1.28 s** (10-run 5x A/B med **1,275.8 ms** vs. W8 `1,283.5 ms` [-7.7 ms], window **1,036.3 ms** [-6.5 ms], `0/10` flushes, `dbt-cache` **253 MiB** [-7.3%]) | **~2.27x** — translated guest code (~86% of Parent main thread), residual materialize/sync/dispatch (~44 ms), off-CPU child wait |
| **Small animation** (140x140 box) | **59.8 fps** (p50 16.7, p95 22.7, j33=0) | 42–45 fps (p50 18.6, p95 53.5, j33=24) | 58.2–58.9 fps (p50 16.6–16.7, j33=2) | 53.7–54.6 fps (p50 16.7–16.8, p95 28.7–31.6, j33=8)\*\*\* | **59.7–60.2 fps** (`max 23.0–30.0 ms`, `j33=0`) | **59.7–60.1 fps** (`p50 16.4–16.7 ms`, `j33=0`, `j50=0`) | **59.9–60.3 fps** (`p50 16.6–16.7 ms`, `j33=0`, `j50=0`) | **60.1–60.2 fps** (`p50 16.6–16.7 ms`, `j33=0`, `j50=0`) | **Native parity (60 fps)** |
| **Full-viewport repaint** | **33.9 fps** (p50 33.1, p95 37.3, max 50.5) | 21.3–22.4 fps (p50 48.6, p95 77.8, max 91.5) | 23.9–24.1 fps (p50 38.9–42.1, max 75.2–78.5) | 22.8–24.7 fps (p50 35.7–48.6, max 66.8–96.0)\*\*\* | **27.9–28.6 fps** (12-win mean **28.21 fps**, med **28.20**, `p50 34.25 ms`, **0 stalls**) | **28.5–29.5 fps** (12-win mean **29.02 fps**, med **29.20**, `p50 33.85 ms`) | **28.5–28.8 fps** (2x A/B vs. W7's `28.3–28.5 fps`; `p50 33.9–34.4 ms`, `flushes=1`) | **28.0–29.0 fps** (5x `full_only` 10-win med **28.50** vs. W8 `28.40`, 7/10 wins; 2x `interactive` 4-win mean **28.68** vs. W8 `27.85` [+0.83 fps, 4/4 wins]; **-5.4%** JIT CPU, **-4.1%** Renderer samples/frame) | **~1.18x** (**~85–86%** of native SWGL); **60 Hz VSync quantization shelf** pins `22–31 ms` frames at `33.3 ms` (`30 fps`); crossing to `60 fps` requires HW rendering (`zwp_linux_dmabuf_v1` / Venus) or Tier 2 |
| **Continuous scrolling** (60 Hz axis) | **60.0 fps** (p50 16.7, p95 20.3, j33=0) | 56.6–59.1 fps (p50 16.8, p95 23.6, j33=1–5) | 53.5–55.0 fps (p50 16.7–16.9, j33=6–7) | 57.8–59.3 fps (p50 16.7–16.8, p95 18.9–22.8, j33=1–2) | **59.6–60.1 fps** (`p50 16.4–16.7`, `j33=0–1`) | **59.3–59.9 fps** (`p50 16.4–16.6`, `j33=0–1`) | **60.0 fps** (`p50 16.1–16.4`, `j33=0–1`) | **59.4–59.8 fps** (`p50 16.4–16.7 ms`, `j50=0`, `max 30.2–33.6 ms`) | **Native parity (60 fps)** |
| **Keyboard typing** (22–23 keys) | **p50 15.3 ms**, p95 16.9, max 18.2 | p50 15.6 ms, p95 17–48, max 18–69 | p50 10.8–12.6 ms, p95 13.8–22.3, max 18.9–33.9\*\* | commit **p50 3.5–4.8 ms**, p95 4.5–7.5\* (VSync **p50 14.3–16.6 ms**\*\*) | *(unchanged from `1195f1fd`)* | *(unchanged from `1195f1fd`)* | *(unchanged from `1195f1fd`)* | *(unchanged from `1195f1fd`)* | **Near-native** (sub-5 ms client commit latency) |

*\*Host `key()` to `DisplaySink::request_frame()` (client Wayland commit) without adding 60 Hz VSync wait; \*\*Full VSync-aligned commit latency (`key()` -> next 60 Hz tick upload finish); \*\*\*Post-Wave 4 `SMALL_ANIM` ran 2 s after `PHASE:READY` (overlapping Firefox's delayed background child spawns); `FULL_ANIM`'s ~400–450 ms frame stall was traced in Post-Wave 5b profiling to `dbt_flushed_invalidate_range_locked()` linearly scanning ~400k capacity-flushed entries under `d->lock` during SpiderMonkey JIT invalidation bursts (see #14); \*\*\*\*Wave 5b (`828bfe94`) ran alternating A/B on `WARM` and `INTERACTIVE` (`STARTUP`, `SMALL_ANIM`, `FULL_ANIM`, `SCROLL`); `COLD` (warm `.dbt`) reflects Wave 5a (`4d14fc94`).*

**Core conclusions:**

1. **Interactive smoothness is near-native after Waves 1–2 and reaches 60 fps parity in Wave 5.** `SMALL_ANIM` runs at **59.3–59.7 fps** (`j33=0–1`), `SCROLL` hits **59.7 fps** (`p50=16.7–16.9 ms`, `j33=0`, `j50=0`), `TYPING` has sub-5 ms commit latency with no BKL tail spikes, and `FULL_ANIM` reaches **27.0 fps** settled (`p50=34.2 ms`, up to `27.9 fps`, ~80% of native SWGL's 33.9 fps). On the Android emulator (`Pixel_4a_API_34`, `-gpu host`), post-VSync `present` dropped from 21.7–25.7 ms to 0.89–3.5 ms with zero wasted no-op swaps; on a physical **Samsung Galaxy S23 (`SM-S9110`, Qualcomm Adreno 740, Android 16, 120 Hz)**, post-VSync `present` achieves **p50 0.60–0.63 ms** (`p95 1.16–1.23 ms`) and pre-VSync `1104x2198` full uploads take **p50 0.79–0.82 ms** with `0` GL errors and `0` wasted swaps (Mali verification still pending).
2. **Wave 3 (#7) cut startup latency by 27–38% (warm) and 18–34% (cold) and eliminated mid-startup code-cache flushes.** Warm startup dropped from **2.67–3.05 s** (`69d91ac6` baseline; `2.56–2.93 s` at `6c2037fc`) to **1.89–1.98 s** (`window` **1.53–1.62 s**), and cold startup dropped from **3.78 s** (empty `.dbt`) / **3.53–4.26 s** (warm `.dbt`) to **3.11 s** / **2.80 s** (`window` **2.30–2.52 s**), while lowering `RssShmem` from 345 MiB to 309–314 MiB. Live cold-block translation symbols dropped from >16% to <2.5% of `WARM_STARTUP` CPU (`dbt_try_fast_loop` 3.52% -> <0.3%, `dbt_plan_group` 4.35% -> 0.74%, `dbt_translate_insn` 4.19% -> 0.65%).
3. **Both suspected Wayland issues, the pre-Wave-1 `futex` hypothesis, and the suspected host-syscall startup bottleneck are ruled out.** Native Firefox emits the same 99–100% damage area and 45–80% no-op frame-callback commits. Post-Wave-1+2 profiling refuted `Compositor`/`SwComposite` `kernel/futex` overhead (`SwComposite` dropped from 65% `sys` to 0% `sys`, and `kernel/futex` is 0.02% of `WARM_STARTUP`). Unbiased call-graph profiling at `ca867e02` (without `APPINE_PERF_MAP=1`) further showed that earlier `el0_svc`/`sys_write`/`libc` spikes were `dbt_perf_map` observer overhead (8.1% of main-thread samples); all non-`Mm::sync_except` Appine kernel syscalls on Parent's main thread total only **~1.8% (~35 ms)**.
4. **Wave 4 (#8–#11) eliminated all four non-JIT startup bottlenecks, cutting warm startup to 1.62–1.68 s (mean 1.64 s, window 1.29–1.33 s) and `RssAnon` to 354–362 MiB.** Compared to `ca867e02`, unbiased Parent main-thread CPU dropped by **27.3%** (`1,994 ms -> 1,450 ms`) and wall time by **24.3%** (`2,235 ms -> 1,691 ms`) on matched frame-pointer builds (`1.64 s` mean on clean `--release --no-default-features`, **~2.0x faster** than the `3.25–3.40 s` baseline). Translated guest execution rose to **72.3%** of Parent's main thread (and **93.5%** of `FULL_ANIM`), leaving only **~253 ms (17.4%)** in remaining template materialization/linking/icache/dispatch and **241 ms** of off-CPU child-process wait as non-codegen startup overhead.
5. **Wave 5 (#12–#13) polished residual DBT materialization and folded Tier 1 forward branches & cross-page blocks, pushing warm startup to 1.42–1.44 s (~2.3x faster than baseline) and settled `FULL_ANIM` to 27.0 fps (+11–14%).** Wave 5a (#12, `4d14fc94`) added 6-bit tagged mapped `.dbt` slots, single-shard batch staging, lock-free trace-hint Bloom filtering + staged trampoline syncs, and capped table pre-sizing (`-43 to -51 ms` `WARM`, `-39 ms` `COLD`). Wave 5b (#13, `828bfe94`) eliminated 84,044 overlapping duplicate tail blocks (`28.4%` of the 128 MiB code cache) and 4 KiB page-boundary splits via in-block forward conditional/`if-else` `B`/dead-terminator folding and cross-page straight-line continuation, cutting `WARM` startup by another **-57 to -70 ms** (`window` **1.13–1.15 s**, `ready` **1.42–1.44 s**, **`0/5` flushes**, `VmRSS` **938 MiB**, `exits_chain` `-20.3%`) while lifting `FULL_ANIM` from `22.2/24.2 fps` to **`24.6/27.0 fps`** (`p50` `38.8 -> 34.2 ms`, `j50` `-47%`).
6. **Wave 6 (#14, `8de989ff`) eliminated the ~400 ms `FULL_ANIM` freeze (`max 392–425 ms -> 53–67 ms`), and Wave 7 (#15, `80b4f0bd`) lifted `FULL_ANIM` from 28.21 to 29.02 fps (median 29.20, peak 29.5 fps, 12/12 alternating A/B wins — ~85.6% of native SWGL) while shrinking `.dbt` disk cache by 19 MiB (-7.0%) with zero startup or non-GUI regression.** Wave 7a (`GROUP_MAX = 128`, 3-register `{T2,T1,T0}` group-base cache with join preservation, `g->anchor` centering) cut `dbt_groups[]` spill/reload samples by **85%** (`4.81% -> 0.70%`; `0.26%` across Top 50 blocks in post-commit `80b4f0bd` `perf`); Wave 7b (unshifted `[R_add, Rn]` fast-loop root, rotated pointer induction, tail-duplicated early back-edge, `FAST_LOOP_MAX_SIDE_EXITS = 8`) promoted `#5 g_7fff9b620fd8` (5.84% of JIT) into a native fast loop; Wave 7c (immutable ELF `.rodata` constant folding with deduplicated trailing literal pools, `HEADER_FLAG_RO_*` `.dbt` persistence, eager `> EAGER_MAX` `.rodata` superpage prefill, and surgical per-library revocation) folded **9,882** blocks across 36 libraries (**7,104** in `libxul.so`, including `#1 g_7fff9b4968e0` `nh 421 -> 412`). Post-Wave 7 `perf` at `80b4f0bd` shows `Renderer` running **98.9%** inside JIT (`69.0%` actual guest work vs. `31.0%` DBT overhead: `~19.6%` soft-TLB, `5.5%` entry checks, `3.9%` `RET`/indirect) and `WARM_STARTUP` main thread spending `71.8%` in JIT and `18.1%` (`211–223 ms`) in materialization/icache/dispatch.
7. **Wave 8 (#16, Route 1) cut `WARM_STARTUP` by another -167 ms (-11.6%, median `1,435.7 -> 1,268.7 ms`, best `1,234.4 ms`; `window` `1,141.6 -> 1,035.3 ms`, -9.3%, `6/6` alternating A/B wins) by background-prewarming up to `80 MiB` of startup-tagged blocks from large (`> 16 MiB`) mapped `.dbt` images on a sibling core during `ld-musl` relocations.** Unbiased `perf` confirms Parent main-thread materialization + icache sync + dispatch dropped **-78.2%** (`202 -> 44 ms`, raising Parent JIT share to **86.3%**) and `file:// Content` child startup CPU dropped **-32.5%** (`166 -> 112 ms`, materialization/sync/dispatch `70 -> 16 ms`, -77.1%), with `0` startup flushes, only `+7.7 MiB` `RssAnon`, unchanged `POST_TRIM VmRSS` (`38.9 vs. 38.8 MiB`), and zero regressions in `INTERACTIVE` (`FULL_ANIM 28.5–28.8 fps`, `SMALL_ANIM`/`SCROLL` `60 fps`), `appine-bench` (`1.39x`), or `appine-lockstep`.
8. **Wave 9 (#17, `1e4bc467`, Direction A: sub-waves 9b+9c+9d+9e) reduced Firefox JIT CPU by -5.4% (`13,756 -> 13,013` unbiased samples; Renderer `-4.1%` samples/frame) and shrank `.dbt` disk cache by -20 MiB (-7.3%, `273 -> 253 MiB`) while empirically exposing the 60 Hz VSync quantization shelf in `FULL_ANIM`.** Raising block/branch/group caps (`9b`), eliding FP-to-FP `dbt_fp_loaded` checks (`9c`, `-65%` `2_fp_loaded` samples), inlining budget-gated same-file immutable leaf `BL`s (`9d`, 100% inlining `#1 g_7fff9b4968e0` into all 4 hot callers with `-10.9%` samples/frame and only `+0.97 MiB` net cache bloat), and eliding fault-precise dead `ADRP`s (`9e`) improved `WARM` startup by `-6.5 to -7.7 ms` (`window 1,036.3 ms`, `ready 1,275.8 ms`, `0` flushes) and lifted `FULL_ANIM` across both `full_only` (`28.40 -> 28.50 fps` median, `7/10` wins) and `interactive` (`27.85 -> 28.68 fps` mean, `+0.83 fps`, `4/4` wins). Because most SWGL frames sit in `22–31 ms` and quantize to 2 VSyncs (`33.33 ms = 30.0 fps`), further single-digit Tier 1 reductions hit diminishing FPS returns; breaking past `30 fps` requires Direction B (GPU/Venus hardware acceleration via `zwp_linux_dmabuf_v1`) or Tier 2. Two other Direction A candidates — `9a` (`dbt_sp_tlb` 1-entry SP stack-page TLB) and `9c-1` (`STUB_GATHER_TLB` dynamic-gather same-page reuse) — regressed FPS on A/B testing and were reverted.

---

## Testbeds and Methodology

### Testbed A: Headless ARM64 Linux (Appine Tier 1 vs. Native Baseline)

- **Host**: Colima ARM64 Linux VM (`6.8.0-117-generic aarch64`, 8 vCPUs on Apple Silicon).
- **Appine build**: `cargo test --release --no-default-features` (Tier 1 DBT, no `borrow-check`, matching Android release kernel behavior). Rootfs store (`704 MiB`, Alpine 3.24 + `firefox 160.0-r0`, `font-dejavu`, `adwaita-icon-theme`) lived at `target/ff-prof/store` on `/work` (macOS virtiofs).
- **Native baseline**: Identical Alpine 3.24 + `firefox 160.0-r0` image (`appine-ff-native`) on VM-local ext4, bridged over a real Linux `AF_UNIX` socket (`/ltp/ff-native/wayland-0`, `recvmsg`/`sendmsg` + `SCM_RIGHTS`) into the exact same `appine_wayland::Compositor` instance and 60 Hz VSync driver.
- **Compositor loop**: A 60 Hz (`16.667 ms`) loop drains `request_frame()`, calls `compositor.snapshot()`, reads damaged rows via `try_with_mapped_bytes()` (falling back to `read_rect_bgra()` if unmapped), and calls `compositor.finish_frame_upload(&uploaded, Some(vsync_ms))`.

### Testbed B: Android ARM64 Emulator (End-to-End `DisplayActivity` + `appine-gles`)

- **Device**: `Pixel_4a_API_34` (`arm64-v8a`, 4 vCPUs, `1080x2340`, 440 dpi, 1.5 GiB RAM) booted headless with `-gpu host` (`Android Emulator OpenGL ES Translator (Apple M2 Pro)`, OpenGL ES 3.0 over Metal).
- **App build**: Debug APK (`--profile release --features test-hooks,borrow-check`) running `DisplayTest#alpineFirefoxWayland` with temporary per-frame stage timing in `hosts/android/src/display.rs`.

### Benchmark Scenarios (`file:///tmp/ff-bench.html`)

All runs render a single page containing a fixed HUD bar, a 140x140 animated box, a `<textarea>`, and 160 styled article cards (gradients, borders, shadows, text). JavaScript reports `performance.now()` `requestAnimationFrame` distributions via `document.title` (`xdg_toplevel.set_title`):

1. `COLD_STARTUP`: Fresh profile (`/tmp/ff-prof`), spawn to first `xdg_toplevel` map and `PHASE:READY` (2 rAF ticks after load).
2. `SMALL_ANIM` (3.5 s): Translate and update text inside the 140x140 box each rAF.
3. `FULL_ANIM` (3.5 s): Change `document.body.style.background`, scroll programmatically (`window.scrollTo`), and update HUD text each rAF, forcing full-viewport SWGL rasterization.
4. `SCROLL` (3.5 s): Inject 190 vertical `wl_pointer.axis` events (`value = 18.0`, `AXIS_SOURCE_FINGER`, 16 ms spacing) over the 160-card list.
5. `TYPING` (~2.2 s): Focus `<textarea>` and inject 22 `KEY_A` press/release pairs spaced ~100 ms apart, measuring host `key()` to next Wayland commit latency.
6. `WARM_STARTUP`: Close Firefox cleanly and relaunch with the existing profile and persisted `dbt-cache/`.

### Measurement Caveats

- **Startup storage asymmetry**: Testbed A placed Appine's store on `/work` (virtiofs) while native Firefox ran on VM-local ext4. Future startup A/B runs should move the Appine store onto `/ltp` (VM-local ext4) to isolate kernel/DBT startup cost from virtiofs overhead.
- **Emulator GPU forwarding**: Host-translated Metal GLES timings on `Pixel_4a_API_34` expose CPU-GPU synchronization stalls and redundant swap calls, but absolute `glTexSubImage2D` bandwidth differs from physical Adreno and Mali mobile GPUs.
- **Live `DbtStats` visibility**: `Machine::dbt_stats()` aggregates exited threads and spaces, so per-phase `DbtStats` deltas exclude live long-running threads (`Renderer`, `firefox` main thread). Per-thread CPU ticks were sampled directly from `/proc/self/task/*/stat` and mapped to guest `/proc/<pid>/task/<tid>/comm`.

---

## Bottleneck Analysis

### 1. Kernel / Networking: `Socket Thread` 200k-locks/s Busy Loop

**Severity**: Critical (startup, small-animation jank, typing tail latency, power)
**Status**: Resolved in `a956e6b7` (BKL-free `ppoll`/`recvfrom`/`getpeername` fast paths)
**Modules**: `kernel/process`, `kernel/net`, `kernel/pipe`, `kernel/files`, `kernel/poll` (`core/kernel/src/syscall/fast.rs`, `core/kernel/src/net.rs`, `core/kernel/src/pipe.rs`, `core/kernel/src/fd.rs`, `core/kernel/src/syscall/poll.rs`)

During every phase, Firefox's `Socket Thread` (`tid=27` in cold run, `tid=1335` in warm run) entered a tight non-blocking spin executing `ppoll(73)` -> `recvfrom(207, len=5)` -> `getpeername(205)`:

```text
[SAMPLE recvfrom #1000..1005]    tid=27   fd=63 len=5 res=-11  (EAGAIN)
[SAMPLE getpeername #1000..1005] tid=1335 fd=63       res=-107 (ENOTCONN)
[SAMPLE getpeername #1001]       tid=1335 fd=80       res=-107 (ENOTCONN)
```

Measured syscall counts per phase:

| Phase | Wall Time | Total BKL Locks | BKL Hold (% Wall) | Total BKL Wait | `ppoll(73)` | `recvfrom(207)` | `getpeername(205)` |
|---|---:|---:|---:|---:|---:|---:|---:|
| `COLD_STARTUP` (run 1) | 4.82 s | 948,258 (196.6k/s) | 2010 ms (41.7%) | 2586 ms | 296,961 | 289,433 | 289,374 |
| `COLD_STARTUP` (run 2, before spin) | 4.69 s | 80,973 (17.3k/s) | 1425 ms (30.4%) | 2288 ms | 8,875 | < 2,600 | < 2,600 |
| `SMALL_ANIM` | 3.67 s | 181,011 (49.3k/s) | 2403 ms (65.5%) | **9139 ms** | 31,414 | 26,044 | 34,279 |
| `FULL_ANIM` | 3.56 s | 194,375 (54.6k/s) | 834 ms (23.4%) | 1628 ms | 56,558 | 49,757 | 44,564 |
| `SCROLL` | 3.58 s | 248,103 (69.4k/s) | 1239 ms (34.7%) | 1995 ms | 69,278 | 50,318 | 33,530 |
| `TYPING` | 2.17 s | 195,077 (90.0k/s) | 431 ms (19.9%) | 359 ms | 50,406 | 78,247 | 39,292 |
| `WARM_STARTUP` | 3.27 s | 674,302 (206.3k/s) | 1278 ms (39.1%) | 946 ms | 258,715 | 362,230 | - |

In `SMALL_ANIM`, cumulative `bkl_wait` hit **9.14 s** over 3.67 s of wall time (an average of 2.5 threads stalled on the BKL simultaneously), dropping frame rate from 59.8 fps (native) to 42-45 fps.

**Resolution (`a956e6b7`):** Comparing `APPINE_STRACE=1` against native Linux 6.8 `strace` on Firefox 160.0 showed that the `ppoll` -> `recvfrom(EAGAIN)` -> `getpeername(ENOTCONN)` TLS handshake spin occurs identically on native Linux—it was not an Appine `poll` revents bug, and the contention came from serializing those non-blocking calls on the global BKL. `a956e6b7` added lock-free `FastInet` and `FastPipe::poll_state` mirrors plus BKL-free fast paths for `ppoll(73)`, TCP `recvfrom(207)` (`EAGAIN`), and stream `getpeername(205)` (`ENOTCONN`):
- **Synthetic BKL contention** (20k `fcntl(F_GETFL)` vs. spinning socket thread): dropped from **5.88x slowdown** (`2.71 ms -> 15.96 ms`) to **1.00x** (`2.52 ms -> 2.49-2.53 ms`).
- **Headless Firefox 160.0 benchmark (22.7 s)**: recorded **3.52M** fast `ppoll`, **3.55M** fast `recvfrom`, and **750k+** fast `getpeername` hits, cutting total BKL syscalls from **~2.5M+** to **~250k** and improving `TYPING` latency from `p50=15.6 ms` (`p95=17-48 ms`, `max=18-69 ms`) to **`p50=6.1-9.0 ms`** (`p95=11.9-13.2 ms`, `max=12.9-17.4 ms`).

---

### 2. Android Display Pipeline: Redundant No-Op Swaps, 2x Overdraw, and Post-VSync Texture Upload Stalls

**Severity**: High (all Wayland GUI apps on Android)
**Status**: Resolved and verified on emulator (`Pixel_4a_API_34`, `-gpu host`) and physical Qualcomm Adreno 740 (`SM-S9110`, Android 16, 120 Hz); physical Mali verification pending
**Modules**: `wayland`, `android/native` (`core/wayland/src/state/commit.rs`, `core/wayland/src/scene.rs`, `hosts/android/src/display.rs`)

Live `appine-gles` stage timings on `Pixel_4a_API_34` (`-gpu host`, Apple M2 Pro Metal GLES 3.0) during `DisplayTest#alpineFirefoxWayland`:

```text
uploaded=true  layers=2 req2vs=11087us wake=242us snap=4us up=21263us fin=8us  draw=1434us swap=410us  total=23119us
uploaded=true  layers=2 req2vs=2109us  wake=35us  snap=3us up=23585us fin=48us draw=1527us swap=524us  total=25687us
uploaded=true  layers=3 req2vs=13346us wake=52us  snap=4us up=19855us fin=24us draw=1359us swap=471us  total=21713us
uploaded=false layers=2 req2vs=17041us wake=22us  snap=4us up=0us     fin=3us  draw=178us  swap=448us  total=633us
uploaded=false layers=2 req2vs=2075us  wake=65us  snap=5us up=1us     fin=4us  draw=422us  swap=3270us total=3702us
```

Three independent inefficiencies appear in this trace:

1. **No-op `eglSwapBuffers` on frame-callback-only commits**: `commit.rs` sets `effects.request_frame = true` whenever `changed_visuals || has_frame_cbs`. `AndroidDisplaySink::request_frame()` unconditionally sets `st.dirty = true`, so `render_thread_main` executes `eglQuerySurface`, `glClear`, fullscreen quad draws, and `eglSwapBuffers` even when zero surfaces changed pixels:
   - `FULL_ANIM`: **122 / 211 (58%)** VSync wakes had no visual change (native: 96 / 212 = 45%).
   - `TYPING`: **93-112 / 121-140 (77-80%)** VSync wakes had no visual change (native: 108 / 134 = 81%).
   - Android emulator test: **~37%** of draws logged `uploaded=false`, spending 0.5-3.7 ms and churning the SurfaceFlinger buffer queue needlessly.
   - **Pareto fix**: Split `DisplaySink` signaling into visual-dirty (`request_frame`) vs. callback-only (`request_vsync`), or skip `glClear`/draw/`eglSwapBuffers` in `render_snapshot()` when no surface uploaded, no layer geometry/cursor changed, and no surface reattach occurred.
2. **2x fullscreen opaque overdraw**: Firefox presents two identical opaque layers covering the entire screen:
   ```text
   layer[0]: uid=6 kind=Toplevel   dst=(0,0,552,1170) buf=1104x2340 scale=2 opaque=true
   layer[1]: uid=3 kind=Subsurface dst=(0,0,552,1170) buf=1104x2340 scale=1 opaque=true
   ```
   `render_snapshot()` runs `glClear` and draws both layers back-to-front even though `layer[1]` completely occludes `layer[0]`. Skipping occluded layers beneath an opaque fullscreen layer (and skipping `glClear` when an opaque layer covers the viewport) cuts fragment shader fill-rate in half.
3. **Post-VSync `glTexSubImage2D` stall (11-24 ms) + idle pre-VSync wait (10-17 ms)**:
   - `appine-gles` sleeps until Android `Choreographer` fires VSync (`req2vs = 10-17 ms` idle after guest commit), then starts uploading a `1104x2340` (10.3 MiB) `RGBA8` texture onto the same `tex_id` still in flight from the previous `eglSwapBuffers`.
   - Uploading onto an in-flight texture forces the GLES driver to stall on the previous frame or allocate a driver-side shadow copy, pushing `up` to **11.5-23.6 ms** and blowing the 16.7 ms budget on every full-frame update.
   - **Pareto fix**: Decouple eager/pre-VSync texture upload from VSync presentation (start uploading as soon as a surface commits, releasing `wl_buffer` early) and use double-buffered textures or PBOs (`GL_PIXEL_UNPACK_BUFFER` / texture ring) to eliminate in-flight GPU-CPU stalls; benchmark both on emulator and physical Adreno/Mali.

**Resolution:** Implemented all three optimizations plus an additional driver unpack bottleneck discovered during `Pixel_4a_API_34` profiling (`GL_UNPACK_ROW_LENGTH != 0` / `GL_UNPACK_SKIP_ROWS != 0` caused 8.0–18.6 ms stalls even on `1024x512` and `6x859` partial updates):
- Split `DisplaySink::request_frame()` (visual changes) vs. `DisplaySink::request_vsync()` (frame-callback-only commits) in `core/wayland`, and added `PresentedScene` deduplication in `GlRenderer` so no-op VSync ticks skip `snapshot()`, GL draw, and `eglSwapBuffers`.
- Added `SceneSnapshot::draw_plan()` / `draw_plan_with()` opaque occlusion culling and replaced `glClear` with `glInvalidateFramebuffer(GL_FRAMEBUFFER, [GL_COLOR])` when an opaque layer covers the viewport.
- Added eager pre-VSync texture upload (`prepare_snapshot` on `request_frame()` wakeup), lazy 2-slot texture ping-pong for large/full updates (`>= 75%` area) when the active slot was sampled by the previous swap, and always-`GL_UNPACK_ROW_LENGTH = 0` mapped uploads (horizontal full-width expansion for `>= 75%`-width tight-stride rects, L1-cached tight packing into `scratch` for narrow/padded rects).
- **Measured on `Pixel_4a_API_34` (`-gpu host`, `DisplayTest#alpineFirefoxWayland`)**:
  - Full-frame upload (`1104x2138`): dropped from **19.9–23.6 ms (post-VSync)** to **0.83–1.45 ms (pre-VSync)**.
  - Partial upload (`1024x512`, `6x859`): dropped from **8.0–18.6 ms** to **0.20–0.46 ms (pre-VSync)**.
  - Post-VSync `present` total: dropped from **21.7–25.7 ms** to **0.89–3.5 ms** (`drawn=1` for Firefox main view, `drawn=2` with popup, `glGetError() == 0` on every frame).
  - Callback-only VSync (`vsync_only`): dropped from **0.63–3.70 ms + wasted `eglSwapBuffers`** to **3–20 us** with **0 swaps**.
- **Measured on physical Samsung Galaxy S23 (`SM-S9110`, Android 16 / API 36, Qualcomm Adreno 740 OpenGL ES 3.2 `V@0676.77.1`, `1080x2340@120 Hz`, `1104x2198` Firefox surface, 2 interactive benchmark runs at `1e4bc467`)**:
  - Pre-VSync full-frame upload (`1104x2198`, 9.7 MiB, `780–810` frames): **p50 0.79–0.82 ms** (`p95 1.42–1.80 ms`, `100%` zero-copy mapped, `0` fallbacks, `635–668` ping-pong slot flips).
  - Pre-VSync partial upload (`1024x512` / `1101x293` / `512x107`, `13–59` frames): **p50 0.07–0.18 ms**.
  - Post-VSync `present` (`702–712` frames): `up` **p50 22–25 us**, `draw` **p50 158–168 us**, `swap` **p50 396–409 us**, **total p50 0.60–0.63 ms** (`p95 1.16–1.23 ms`, `opaque_fs = 100%`, `drawn = 1,132–1,159 / 1,832–1,869` layers, `glGetError() == 0` on every frame).
  - Callback-only VSync (`vsync_only`, `973–981` ticks): **p50 25–27 us** (`p95 53–54 us`) with **0 swaps**.

---

### 3. Kernel / Memory: `madvise(MADV_DONTNEED)` and `munmap` BKL Shootdowns

**Severity**: High (scrolling/animation jank, typing latency, BKL contention)
**Modules**: `kernel/mm`, `kernel/mmu` (`core/kernel/src/mm.rs`, `core/kernel/src/syscall/mem.rs`)

Firefox's allocator (`scudo-malloc` / `mozjemalloc`) and IPC shared-memory buffers issue high-frequency small `MADV_DONTNEED` (`advice = 4`, 4-24 KiB ranges) and `munmap` (4 KiB-2 MiB ranges) calls:

| Phase | `madvise(233)` Calls | `munmap(215)` Calls (Total Time) | `mmap(222)` Calls | `Exit::Kick` Count |
|---|---:|---:|---:|---:|
| `SMALL_ANIM` (3.67 s) | **29,262** (8.0k/s) | - | 2,690 (89 ms) | **5,487** |
| `FULL_ANIM` (3.55 s) | 4,631-7,440 | - | 1,161-1,299 | 1,794-3,538 |
| `SCROLL` (3.57 s) | **5,505-28,729** | **993 (486.6 ms)** | 1,170-2,558 | **3,446-5,115** |
| `TYPING` (2.26 s) | **8,838-52,370** (up to 23k/s) | 3,582 (10 ms) | 3,757 (24 ms) | 543-3,023 |

During `SCROLL`, `munmap` alone accounted for **486.6 ms of 818.5 ms total BKL hold time (59.5%)**, with single 4 KiB unmaps taking **65-98 us** under the BKL because `Mm::sync()` -> `shootdown_users()` kicks all active guest threads in the 60-thread Firefox parent process and waits for them to exit guest code while holding the BKL.

**Pareto candidates investigated and resolved:**
- **Root cause of multi-millisecond `shootdown_users()` stalls (50–74% of all BKL hold time)**: Per-shootdown instrumentation revealed that `shootdown_users()` itself takes `<= 2 us` at p90, but p99 hit **5.4–9.1 ms** (max **15.3–19.2 ms**, burning 2.2M–6.5M `sched_yield`s under the BKL) whenever `Renderer` or `SwComposite` was inside `exec_memop(APPINE_MEMOP_MEMCPY)` writing into `[Shared /memfd:mozilla-ipc (deleted)]` while `in_guest == true`. `memfd_create` called `Store::create_anonymous()`, which ran a SQLite `persistent_transaction` and created+unlinked a disk-backed file under `<store>/objects/` (virtiofs / Android flash) rather than RAM (`appine_hal::memfd`), so host write faults into Firefox IPC shared memory stalled `memcpy` for **6–10 ms** per call!
- **Zero-PTE `munmap` / `mprotect` shootdowns**: 22–34% of `munmap` calls during startup (and 7–15% during interactive phases) unmapped `PROT_NONE` reservations or unfaulted `> EAGER_MAX` VMAs with zero soft-MMU PTEs, yet still pushed to `graveyard` and set `dirty = true`.
- **`MADV_NOHUGEPAGE` and `pagemap = false` (Android)**: `MADV_NOHUGEPAGE` accounted for only 108–216 calls (`< 0.2 ms`, kept `EINVAL` per `kernel/mm` D36). Simulating Android's unreadable `/proc/self/pagemap` (`discard_with_pagemap(..., false)`) confirmed that once `memfd` disk stalls are gone, `MADV_DONTNEED` soft-PTE zapping (required for sound `Mm::swappable_nonresident_pages()` swap attribution) adds only `0–10 ms` of shootdown hold time (`p99 = 4–19 us`) across 3.5 s phases.

**Resolution:**
- Added `Store::create_memfd` (`core/kernel/src/vfs/store.rs`) backing guest `memfd_create` with host RAM `appine_hal::memfd` + an `nlink = 0` `EphemeralInode` (zero SQLite writes, zero `<store>/objects/` files or `ephemeral_dir` creation; falls back to `create_anonymous` only if host `memfd_create` fails). Wired lazy ephemeral reclamation via `inotify::Registry::closed_ephemeral`, `Store::mapped_ephemeral` (deferred without arming `sweep_bits` while mapped), and `tl_sweep::EPHEMERAL_CLOSED` (noted on last ephemeral close, ephemeral `Mm::munmap`, and `Mm::drop`), cleaning up `Kernel::seals` on release.
- Updated `Mm::munmap` and `Mm::protect` (`core/kernel/src/mm.rs`) to check `mmu.next_present` so zero-PTE ranges skip `dirty = true`, `graveyard` pinning, and `shootdown_users()` (still invalidating page watches and deferring `HostRegion::drop` past the BKL), and skipped `graveyard` pushes for `vma.reserved()`.
- **Measured on headless Firefox 160.0 (`/work/target/ff-prof/store`, baseline `d6fe729e` -> optimized):**
  - **Shootdown BKL hold (instrumented A/B)**: `SMALL_ANIM` **1,087–1,516 ms -> 13.9 ms** (**78–109x faster**, `p99`: 8.3–9.1 ms -> 29 us), `FULL_ANIM` **533.8 ms -> 1.84 ms** (**290x faster**, `p99`: 5.39 ms -> 8 us), `SCROLL` **777.1 ms -> 2.27 ms** (**342x faster**, `p99`: 6.28 ms -> 11 us), `WARM_STARTUP` **17.4–41.5 ms -> 8.13 ms** (**2–5x faster**).
  - **Total BKL hold / wait (instrumented A/B)**: `SMALL_ANIM` hold **2,194–2,253 ms (61%) -> 917 ms (24.9%)**, wait **7,975–9,720 ms -> 2,075 ms (-77%)**; `SCROLL` hold **1,054 ms (30%) -> 203.5 ms (5.7%)**, wait **1,900 ms -> 102.2 ms (-95%)**.
  - **End-to-end uninstrumented Firefox results (2 runs)**: `WARM_STARTUP` window **2,598–2,675 ms -> 2,177–2,229 ms (-15%)**, ready **3,375–3,452 ms -> 2,937–3,058 ms (-12%)**; `SMALL_ANIM` **41.8–46.5 fps -> 50.3–56.1 fps (+21%)**, `p95` **45.7–50.8 ms -> 25.8–28.6 ms (-44%)**, `j33` **18–23 -> 6–7 (-67%)**; `FULL_ANIM` **19.6 fps -> 23.5–25.2 fps (+20–29%)**; `TYPING` `max` **26.5–94.4 ms -> 26.1–26.4 ms**.

---

### 4. Tier 1 DBT / Startup: `CodeGroup` Evicts Every Firefox Child Process

**Severity**: High (cold/warm startup, new tab latency, multi-process RAM)
**Status**: Resolved (`CodeGroup` bounded range demotion, re-joinable/re-foundable leaves, `DbtSpace::unshare`, and `APPINE_DBT_SOURCES = 256`)
**Modules**: `kernel/mmu`, `kernel/dbt-cache`, `engine/dbt` (`core/kernel/src/mm.rs`, `core/engine/src/c/{dbt.c,dbt_internal.h,dbt_trace.c}`, `core/engine/include/appine/engine.h`, `core/engine/src/lib.rs`)

Both headless Linux and Android emulator logs reproduced the same failure on every Firefox launch:

```text
Tier 1: an address space leaves the shared translations of inode 6000 (10 members): an executable mapping differs from theirs
[SAMPLE codegroup conflict #0] ranges=92 existing=(0x7fffbf70c000..0x7fffbf73d000 ino=525509 off=0x0) vs new=(0x7fffbf6ed000..0x7fffbf71c000 ino=527002 off=0xa000)
[SAMPLE codegroup conflict #2] ranges=96 existing=(0x7fff92b68000..0x7fff92bf9000 ino=525781 off=0x0) vs new=(0x7fff92b53000..0x7fff92b72000 ino=525797 off=0x0)
```

- **100% of rejections (36/36)** were `same_file` conflicts inside `CodeGroup::extend()` (`priv_overlap=0`, `claim_overlap=0`, `max_ranges=0`).
- **Root cause**: Three coupled issues caused Firefox to spin up 4–6 separate 128 MiB W^X `DbtSpace` instances for the same `firefox` binary and flush warm pooled spaces on relaunch:
  1. **Sticky `unshareable = true` on early layout divergence**: Exec'd child processes (`forkserver`, `Socket Process`) joined the parent's `CodeGroup` at 3 initial mappings (`firefox`, `ld-musl`, `vdso`), conflicted on their very first `.so` (`libmozsandbox.so`), were evicted, and latched `unshareable = true` forever—preventing `forkserver` from founding a shared group for its forked content/RDD/utility children.
  2. **Whole-process eviction on single late-`dlopen` conflicts**: Forked content/RDD/utility processes shared 89 identical `.so`s (**151 MiB**, including the 105 MiB `libxul.so`), yet a single late `dlopen` (`libsoftokn3.so.133` overlapping `libavcodec.so` or `ino=921386`) evicted the entire process out of the group into a fresh `DbtSpace`.
  3. **`APPINE_DBT_SOURCES = 64` warm-pool truncation**: `CodeGroup::file_sources()` / `Mm::code_sources()` truncated Firefox's 92–124 `.so` mappings at 64 entries (dropping `libxul.so` and upper libraries from `d->parkable`), so `dbt_recheck` hit `bad * 2 > live` (50%) and flushed warm pooled spaces on every relaunch.
- **Resolution:**
  - Added `DbtSpace::unshare` (`appine_dbt_unshare` returning `UnshareResult::{Ok, FlushPending, OutOfMemory}` plus `shared_ranges_contains` / `dbt_trace_retire_outside_ranges`) in `core/engine` to atomically publish shrunk `shared_ranges`, advance `inval_seq`, and retire every `tag == 0` block/trace outside the remaining ranges under a single `d->lock`.
  - Added `CodeGroup::demoted` and `CodeGroup::admit_or_demote` in `core/kernel/src/mm.rs`: when a live member conflicts on bounded ranges while still sharing the group's core (`>= 50%` of member bytes and `>= 50%` of group bytes or matched range count—immune to `ld-musl` pre-carve ELF spans—with cumulative demoted bytes `<= 25%` and `<= 64` intervals), only the conflicting registered ranges are demoted to per-member private tags (`unshare`) while pruning `group.disk_sources` and `group.memops`, filtering `record_disk_sources` / `accepts_disk_load` to `group.covers`, and keeping `ranges` strictly disjoint from `demoted` and `claims`.
  - Replaced immediate sticky `unshareable` on multi-member group leaves with a bounded `group_leaves` counter (`MAX_GROUP_LEAVES = 2`, plus `MAX_GROUPS_PER_KEY = 4` open groups per inode and tag allocation deferred until `admit_new` succeeds), allowing `forkserver` to found a shared group for all child processes.
  - Raised `APPINE_DBT_SOURCES` / `DbtSpace::SOURCES` from `64` to `256` (matching `CodeGroup::MAX_RANGES = 256`) so all Firefox libraries remain parkable across warm pool reuse.
- **Measured A/B on headless Firefox 160.0 (VM-local ext4 `/ltp/ff-prof/store`, 3-pass protocol: `COLD` + `WARM` + 4-tab `MULTITAB`, baseline `3a3fe189` -> optimized):**
  - **Late `CodeGroup` evictions**: 2–4 per launch -> **0** (all late `dlopen` conflicts demoted in place across 5-member `forkserver` group).
  - **4-tab `MULTITAB` multi-process memory**: `VmRSS` **1,463–1,818 MiB -> 1,339–1,371 MiB (-124 to -446 MiB, -9–25%)**, `RssShmem` **419–507 MiB -> 289–361 MiB (-58 to -218 MiB, -14–43%)**, `window` **1,920–2,318 ms -> 1,717–2,259 ms**.
  - **`COLD` startup (warm `.dbt` cache)**: `ready` **3,626–3,631 ms -> 3,408–3,469 ms (-162 to -218 ms, -5–6%)**, `VmRSS` **1,193–1,474 MiB -> 1,074–1,207 MiB**, `RssShmem` **450–556 MiB -> 364–411 MiB (-86 to -145 MiB)**.
  - **`WARM` startup**: `ready` **2,500–3,087 ms -> 2,401–3,014 ms**, `window` **1,895–2,241 ms -> 1,854–2,007 ms**, `VmRSS` **1,013–1,369 MiB -> 990–1,087 MiB**.
  - **DBT engine churn (across 3 launches)**: `flushes` **7 -> 5–6** (both warm `dbt_recheck` flushes eliminated), `invalidated` **83k–98k -> 45k–73k (-25–54%)**, true-cold `blocks` **3.83M -> 3.51M (-314k / -8.2%)**; `SMALL_ANIM` **47.3 -> 51.2 fps** (`p95` 35.4 -> 28.8 ms).

---

### 5. Android Input / Wayland Seat: Touchpad Scroll Protocol Gaps

**Severity**: Medium (scrolling feel and gesture smoothness)
**Status**: Resolved (atomic X/Y `wl_pointer.frame` and `wl_pointer.axis_stop` end-to-end across `wayland`, `android/native`, and `android/display`)
**Modules**: `android/display`, `wayland`, `android/native` (`DisplayInputView.kt`, `DisplayTouchpad.kt`, `Native.kt`, `hosts/android/src/{display,lib}.rs`, `core/wayland/src/{compositor.rs,state/seat.rs}`)

Code inspection revealed two Wayland pointer-axis gaps affecting Firefox APZ and GTK3 scrolling:

1. **Missing `wl_pointer.axis_stop`**: `DisplayTouchpad` stops emitting `scroll()` when fingers lift, but never notifies the compositor to emit `wl_pointer.axis_stop`. Without `axis_stop`, GTK3 and Firefox APZ cannot terminate a finger-scroll gesture cleanly or trigger kinetic fling deceleration.
2. **Split X/Y `wl_pointer.frame` packets**: `DisplayInputView.scroll()` issues two separate JNI calls (`Native.displayPointerAxis` for Y, then X) on every diagonal two-finger `ACTION_MOVE`, producing two `wl_pointer.frame` events per input sample instead of one atomic frame containing both axes.

**Resolution:**
- Added `Compositor::pointer_axis_frame` (with `pointer_axis` delegating for single-axis callers) and `Compositor::pointer_axis_stop` in `core/wayland` (`seat.rs`, `compositor.rs`): diagonal scroll frames emit `axis_source` once (v5+, validated), per-axis `axis_value120` (v8+) / `axis_discrete` (v5–7) and `axis` (skipping zero/non-finite axes), and a single `wl_pointer.frame`; `pointer_axis_stop` emits `axis_source` + `axis_stop` + `frame` on v5+ pointers without auto-entering when unfocused.
- Updated `AndroidDisplay::pointer_axis` / `Native.displayPointerAxis` to forward X and Y axes atomically in one JNI call and added `AndroidDisplay::pointer_axis_stop` / `Native.displayPointerAxisStop`.
- Updated `DisplayTouchpad` to track active X/Y scroll axes and emit `Sink.scrollStop` once when leaving 2-finger state (finger lift, 3rd finger down) or on `cancel()`, and updated `DisplayInputView` to forward both touchpad scroll and hardware `ACTION_SCROLL` atomically while allowing `scrollStop` during `resetInput()` even after Privacy lock.
- **Verified**: `appine-wayland` (35 tests + clippy), `appine-android` clippy, `appine-run --test wayland`, `DisplayInputUnitTest` (10 JVM tests), Android `lintDebug`, and `Pixel_4a_API_34` emulator `DisplayTest#alpineFootInputImeExtraKeysAndTouchpad` + `DisplayTest#alpineFirefoxWayland` (0 failures, 0 skipped).

---

### 6. Software WebRender Compute Ceiling (`Renderer` Thread & `Compositor`/`SwComposite` Sync)

**Severity**: Medium (full-viewport animation ceiling: 24.6–25.9 fps vs. 33.9 fps native)
**Status**: Profiled at `6c2037fc` (`Compositor`/`SwComposite` futex overhead ruled out; `Renderer` SWGL profile is flat with no single low-hanging DBT win)
**Modules**: `engine/dbt`, `engine/dbt-opt`, `kernel/futex`

Pre-Wave-1 per-thread CPU breakdown across the full headless benchmark run (10 ms host ticks, `user / sys`):

| Host Comm | Guest Process & Thread | User Ticks | Sys Ticks | Total | Share of Sys | Role |
|---|---|---:|---:|---:|---:|---|
| `guest-13` | `firefox` (Main Thread) | 719 | 99 | 818 | 12% | UI, GTK3, startup, DOM/IPC |
| `guest-78` | `firefox` (`Renderer`) | 475 | 71 | 546 | 13% | SWGL rasterization (298/8 = 86% of 1 core during `FULL_ANIM`) |
| `guest-27` | `firefox` (`Socket Thread`) | 167 | 43 | 210 | 20% | Busy-looping `ppoll`/`recvfrom`/`getpeername` (#1) |
| `guest-264` | `file:// Content` (Main) | 148 | 10 | 158 | 6% | JS rAF, layout, DOM updates |
| `guest-99` | `firefox` (`Compositor`) | 46 | **102** | 148 | **69%** | Frame sync / futex / Wayland commit |
| `guest-410` | `Privileged Cont` (Main) | 118 | 11 | 129 | 9% | Browser chrome content |
| `guest-280` | `firefox` (`SwComposite`) | 43 | **79** | 122 | **65%** | SWGL tile compositing + futex sync |
| `guest-220` | `firefox` (`DOM Worker`) | 77 | 41 | 118 | 35% | Background workers |

`appine-wayland` consumed less than 18 ticks (< 180 ms) across the entire 25 s run and did not appear in the top 25 threads.

**Post-Wave 1+2 profiling results (`6c2037fc`, `/ltp/ff-prof/store`, `APPINE_PERF_MAP=1` + `perf record -e cpu-clock -F 999`):**

1. **`Compositor` / `SwComposite` `sys` overhead disappeared (futex hypothesis refuted).** Once Waves 1–2 eliminated BKL contention and `memfd` shootdowns, `SwComposite` dropped from 65% `sys` to **0% `sys`** across interactive phases (`9–26 user / 0–1 sys` ticks), `Compositor` dropped to **4–13 total ticks** (`0–2 sys`), and `host:kernel_futex` accounted for only **0.02%** of `WARM_STARTUP` samples.
2. **`Renderer` (SWGL) `FULL_ANIM` profile is user-bound and flat.** During `FULL_ANIM` (3.5 s), `Renderer` saturates 96% of 1 core (`316–333 user / 3–7 sys` ticks, 98–99% user). In `perf` (`2,972` `Renderer` samples, `4,513` total phase samples), **96.8%** of `Renderer` samples execute inside translated `g_*` blocks, while `dbt_shared_routines` (`emit_refill`, etc.) is **0.5%**, host Rust **0.2%**, host kernel **1.2%**, and host `libc` **0.4%**.
3. **SWGL hotspot concentration and disassembly (`libxul.so`):** Unlike `llama.cpp` (where 7 loops account for 75–85% of CPU), `Renderer` spreads across **313 unique blocks** — **Top 10 = 30.9%**, **Top 20 = 41.3%**, **Top 50 = 62.9%**, **Top 100 = 83.4%**:
   - Tight span-fill loops such as `libxul.so+0x80916a4` (`str w1, [x15], #4; cmp x15, x16; b.cc`, 1.6%) are **already strip-mined by `dbt_try_fast_loop`** (516 B host code).
   - The top blocks (`0x80968e0` 6.5%, `0x8096b00` 6.0%, `0x81f4ee0` 3.8%, `0x8221000` 3.4%, `0x81f4c78` 2.8%) are large NEON/FP texture sampling and brush shader blocks containing heavy `[sp]`/`[x29]` stack spills, `[x19, #...]` struct loads, and bounds-checked indexed gather loads (`add x9, x8, w9, sxtw; ldr h19, [x8]`). The remaining ~1.3x gap vs. native comes from general per-block DBT memory-check overhead spread across dozens of shader blocks rather than a single missing SIMD fast loop or refill pathology.

---

### 7. Tier 1 DBT / Startup: Mid-Startup `TABLE_LIMIT` Flushes, 32 MiB `.dbt` Truncation, and Warm-Pool Eviction

**Severity**: High (remaining 4.5–5.5x cold/warm startup gap: 3.53–4.26 s cold, 2.56–2.93 s warm vs. 0.78 s / 0.56 s native)
**Status**: Resolved (`TABLE_BITS = 20`, capped MT speculative pretranslation, single-pass `scan_block` / `nogroup_bloom` / `dbt_plan_group` fast-paths, 256 MiB template arena with lazy `2^19` buckets & 56 B headers, 128 MiB `.dbt` images with off-BKL `import_dbt_templates` for `> 16 MiB` libraries)
**Modules**: `engine/dbt`, `kernel/dbt-cache` (`core/engine/include/appine/engine.h`, `core/engine/src/c/{dbt_internal.h,dbt.c,dbt_cache.c,dbt_disk.c,dbt_group.c}`, `core/engine/src/lib.rs`, `core/kernel/src/dbt_cache.rs`)

Even on `WARM_STARTUP` with a warm profile and 19 persisted `.dbt` files on VM-local ext4, Firefox's main thread still burns `219–235 user / 16–19 sys` ticks (2.35–2.54 s CPU out of 2.56–2.93 s wall time), and `DbtStats` records **`+828k to +915k` blocks (`+11.7M to +12.5M` guest instructions)** translated live during `WARM_STARTUP` alone.

`WARM_STARTUP` `perf` breakdown (`4,484` samples, `APPINE_PERF_MAP=1`):

| Category | Share | Key Symbols / Notes |
|---|---:|---|
| **Translated guest blocks (`[JIT] g_*`)** | **30.27%** | Guest execution (`shared_routines` adds `1.90%`) |
| **Live DBT translation + icache sync** | **30.50%** | `dbt_plan_group` (4.35%), `dbt_translate_insn` (4.19%), `dbt_try_fast_loop` (3.52%), `sync_written` (2.61%), `dbt_run` (1.78%), `dbt_link_block` (1.72%), `prepare` (1.58%), `dbt_nogroup_key` (1.05%), `dbt_emit_stubs` (1.00%), host `icache` (0.40%) |
| **Host Linux kernel** | **16.86%** | `el0_svc` / syscall entry (`11.34%`), `try_to_wake_up` / sched (`3.34%`), `el0_da` / `__pi_clear_page` (`2.18%`) |
| **Host `libc` & other runtime** | **13.34%** | `libc.so.6` (`7.27%`), other host functions (`6.07%`) |
| **Appine kernel (`mm`, `vfs`, misc)** | **2.68%** | `kernel_other` (`1.34%`), `kernel_mm` (`1.06%`), `kernel_vfs_store` (`0.26%`), `kernel_futex` (`0.02%`) |
| **On-disk `.dbt` prewarm** | **0.44%** | `install_verified` (`0.29%`) — tiny because `libxul.so` is truncated |

Three coupled engine/cache limits explain why `libxul.so` (`595,789` unique PCs) was translated **2,563,103 times (4.3x duplication, 74.5% of all translated blocks)** across one cold + one warm launch:

1. **Mid-startup `TABLE_LIMIT` (`393,216`) `flush_world()` thrashing**: `TABLE_BITS = 19` sets `TABLE_LIMIT = 393,216` (`core/engine/src/c/dbt_internal.h:47-49`). Per-arena `perf.map` analysis showed Firefox's parent process and 5-member `forkserver` group repeatedly hitting **exact `393,216` blocks** while host code usage was only **107–117 MiB** (below the 128 MiB `CODE_CACHE_BYTES` ceiling), triggering `flush_world()` mid-startup and wiping every prewarmed and translated block.
2. **`.dbt` disk-cache truncation at `MAX_IMAGE_BYTES = 32 MiB`**: `core/kernel/src/dbt_cache.rs:20` caps each `.dbt` image at 32 MiB. `libxul.so`'s cache file (`37f193dad...dbt`) hit `32.00 MiB` with only **72,975 entries** (~460 B/record — ~12–20% of its startup working set), forcing live translation of the remaining blocks on every launch.
3. **Warm `DbtSpace` pool eviction on exit**: `POOL_KEEP_MAX_BLOCKS = 262,144` (`dbt_internal.h:429`) and `POOL_KEEP_WORDS = 64 MiB` (`dbt.c:466`) cause `keep = false` → `dbt_flush_locked()` when Firefox exits, discarding the entire in-memory `DbtSpace` so `WARM_STARTUP` never gets an in-memory warm-pool hit.
4. **Cold-block translation overhead**: For blocks that must be translated live, `dbt_try_fast_loop` (3.52%) and `dbt_plan_group` (4.35%) run eagerly even on one-shot startup blocks.

**Additional root causes found during implementation and profiling:**
- **Multithreaded speculative `pretranslate_cond_targets` bloat**: With Firefox's ~60 threads (`nthreads > 1`), `pretranslate_cond_targets` ran up to 96 MiB and speculatively compiled **+51% extra untaken cold conditional targets** (~43 MiB in Parent, ~20 MiB in `forkserver`), overflowing the 128 MiB `CODE_CACHE_BYTES` mid-startup even after raising `TABLE_LIMIT`.
- **32 MiB `TEMPLATE_BYTES` arena wipes**: During a single cold launch, the global template arena hit 32 MiB and wiped **14 times**, discarding startup templates before `Mm::drop` so `libxul.so` exported only 14–17 MiB (32k–40k shutdown blocks) and `forkserver` missed cross-process templates.
- **Eager prewarming of `> 16 MiB` multi-process `.dbt` files**: Eagerly prewarming a 109–128 MiB `libxul.so.dbt` (~70–80 MiB host code, mixing Parent-only and `forkserver`-only blocks) into both Parent and `forkserver` took 308 ms (200 ms under BKL) and overflowed Parent's 128 MiB `d->cache` mid-startup, regressing `PASS4` from 2.25 s to 2.77 s.
- **Warm-pool RSS/flush trade-off**: Raising `POOL_KEEP_WORDS` to 160 MiB retained bloated post-interactive spaces (+150–200 MiB idle RSS) and triggered extra mid-startup flushes on relaunch (`2,047 ms` vs `1,953 ms` with empty pool + imported templates), so keeping `POOL_KEEP_WORDS = 64 MiB` and `POOL_KEEP_MAX_BLOCKS = 262,144` proved strictly better on both latency and Android RSS.
- **`PendingQueue::persisted` count inflation**: `flush_pending()` recorded live `job.blocks` instead of the actual exported/published image `entry_count()`, suppressing follow-up growth merges after truncated exports.

**Resolution:**
- **Table & speculative pretranslation (`dbt_internal.h`, `dbt.c`)**: Raised `TABLE_BITS` `19 -> 20` (`TABLE_LIMIT = 786,432`) while keeping `WORDS_LIMIT` fixed at `96 MiB`. Capped `pretranslate_cond_targets()` to `PRETRANS_MAX_CACHE_WORDS = 4 MiB` / `PRETRANS_MAX_BLOCKS = 8192` so small MT workloads keep speculative chaining while large binaries avoid dead code-cache bloat and mid-startup flushes.
- **Cold-block translation fast-paths (`dbt_internal.h`, `dbt.c`, `dbt_cache.c`, `dbt_disk.c`, `dbt_group.c`)**: Replaced `scan_block_uses_fp()` with single-pass `scan_block()` so blocks without a self-loop back-edge or cross-page fallthrough (~99% of `libxul.so` blocks) skip `dbt_try_fast_loop()` with identical codegen; added a 256-bit `nogroup_bloom[4]` page filter guarding `dbt_is_nogroup()` / `dbt_nogroup_key()`; added an early-out in `dbt_plan_group()` when the next instruction is a block terminator or beyond `x->limit`.
- **Template arena & compact header (`dbt_internal.h`, `dbt_cache.c`, `engine.h`, `lib.rs`)**: Raised demand-paged `TEMPLATE_BYTES` `32 MiB -> 256 MiB` and `TEMPLATE_BUCKET_BITS` `16 -> 19` (`524,288` buckets, lazily `dbt_zalloc`'d and reclaimed via `MADV_DONTNEED` in `template_reset()` / `dbt_template_trim()` so OOM trim reclaims 100% of bucket RSS); compacted `struct template` from 80 B to 56 B; exposed monotonic `appine_dbt_template_generation()` / `dbt_template_generation()`.
- **128 MiB `.dbt` cache & off-BKL template import (`engine.h`, `dbt_internal.h`, `dbt_disk.c`, `lib.rs`, `dbt_cache.rs`)**: Raised `APPINE_DBT_DISK_MAX_BYTES` / `MAX_IMAGE_BYTES` / `MAX_PENDING_BYTES` to `128 MiB` and `KEEP_MAX_BLOCKS` to `393,216` with `DISK_MAX_HOST_BYTES = 96 MiB` and `PREWARM_HEADROOM_WORDS = 4 MiB`. Added `PREWARM_MAX_IMAGE_BYTES = 16 MiB`: smaller images eagerly prewarm as before, while larger multi-process libraries (`> 16 MiB`, e.g. `libxul.so`) import once off-BKL via `import_dbt_templates`, deduplicated across processes via `DbtDiskCache::imported` keyed by `dbt_template_generation()` (invalidated on reset/trim and evicted per key on publish). Added `DbtCacheImage::entry_count()` so `flush_pending()` records actual persisted counts.

**Measured A/B on headless Firefox 160.0 (`/ltp/ff-prof/store` ext4, baseline `69d91ac6` vs. post-#7 across 2 runs — Run A from empty `.dbt`, Run B from steady-state `.dbt`):**

| Pass / Metric | Baseline `69d91ac6` | Post-#7 (Run A / Run B) | Delta |
|---|---:|---:|---|
| `PASS1_COLD` (empty `.dbt`, fresh profile) | window 2,890 ms / ready **3,782 ms** (`1,134k` blocks, `29k` shared, `flushes=1`) | window **2,523 ms** / ready **3,107 ms** (`847k` blocks, `266k` shared) | **-675 ms (-17.8%)** |
| `PASS1_COLD` (warm `.dbt`, fresh profile) | ready 3,530–4,260 ms (`6c2037fc`) | window **2,299 ms** / ready **2,800 ms** (`685k` blocks, `348k` shared) | **-730 to -1,460 ms (-21–34%)** |
| `PASS3_POOL_WARM` (warm relaunch) | window 1,782 ms / ready **2,674 ms** (`917k` blocks, `flushes=1`) | window **1,546–1,601 ms** / ready **1,948–1,977 ms** (`476k–575k` blocks) | **-697 to -726 ms (-26–27%)** |
| `PASS4_DISK_STEADY` (fresh `Machine` + `trim_memory()`, warm `.dbt`) | window 1,842 ms / ready **2,700 ms** (`986k` blocks, `flushes=1`, `VmRSS=1,060`, `RssShmem=345 MiB`) | window **1,533–1,618 ms** / ready **1,893–1,979 ms** (`490k–574k` blocks, `200k–334k` shared, `VmRSS=1,130–1,146`, `RssShmem=309–314 MiB`) | **-721 to -807 ms (-27–30%)**, `RssShmem` **-31 to -36 MiB** |
| `libxul.so` `.dbt` cache | 14.0–17.1 MiB (`32.6k–40.3k` entries) | **61.7–128.0 MiB** (`134k–257k` entries) | **3.6–7.5x** coverage |
| Interactive (`PASS2_DISK_WARM`) | `SMALL_ANIM` 58.2 fps (`j33=3`), `FULL_ANIM` 23.1 fps (`p50=47.2`), `SCROLL` 50.1 fps, `TYPING` p50 11.4 / p95 44.2 / max 63.4 ms | `SMALL_ANIM` **58.2–58.9 fps** (`j33=2`), `FULL_ANIM` **23.9–24.1 fps** (`p50=38.9–42.1`), `SCROLL` **53.5–55.0 fps**, `TYPING` p50 **10.8–12.6** / p95 **13.8–22.3** / max **18.9–33.9 ms** | Preserved / improved |

- **Post-#7 `WARM_STARTUP` `perf` profile**: `dbt_try_fast_loop` **3.52% -> < 0.3%**, `dbt_plan_group` **4.35% -> 0.74%**, `dbt_translate_insn` **4.19% -> 0.65%**, `dbt_emit_stubs` **1.00% -> < 0.3%**, `dbt_nogroup_key` **1.05% -> 0.32%**, `prepare` **1.58% -> 0.69%**; top remaining DBT symbols are template materialization (`dbt_template_fetch` 4.81%, `sync_written` 2.88%, `dbt_link_block` 1.78%).
- **Non-GUI & correctness verification**: `appine-bench` geomean **1.42x** (`sha256 1.06x`, `lz 1.91x`, `sort 1.49x`, `crc32 1.02x`, `vm 1.88x`; zero regressions); `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings), `cargo test --workspace` (33 suites, 1,337 passed, 0 failed, incl. `oom_check_trims_real_dbt_pool_under_root_pressure`), and `appine-lockstep --iterations 200000` (Default & Go, 0 mismatches).

---

### Post-Wave 3 Unbiased Startup Profile (`ca867e02`)

To plan Wave 4 without guesswork, we re-profiled `WARM_STARTUP` and `COLD_STARTUP` on `ca867e02` against a VM-local ext4 copy of the store (`/ltp/ff-prof-w4/store`, steady-state `.dbt` cache totaling 128–145 MiB) using release binaries built with debug symbols and frame pointers (`--no-default-features`, `-C force-frame-pointers=yes`, `-fno-omit-frame-pointer -g`) and scoped `perf record -F 999 -e cpu-clock -g --call-graph fp` strictly spanning Firefox `spawn` to `PHASE:READY`.

**Observer-effect correction (`APPINE_PERF_MAP=1`):** Comparing `APPINE_PERF_MAP=1` (`2,590 ms`, `2,239` main-thread samples) against an unbiased run without `APPINE_PERF_MAP` (`WARM_NOMAP`: `window=1,823 ms`, `ready=2,235 ms`, `1,994` main-thread samples) revealed that `dbt_perf_map` itself accounted for **8.1%** of main-thread samples (`sys_write` 4.4%, `el0_svc` 0.9%, `libc` 2.2%, self) and inflated startup by ~350 ms. Removing `APPINE_PERF_MAP=1` gives an unbiased view of the real critical path.

**Parent main-thread (`guest-7`) 100% budget in unbiased `WARM_NOMAP` (`1,994` samples ≈ `1,994 ms` CPU / `2,235 ms` wall):**

| Bucket | Main Thread | Share | Key Functions / Evidence |
|---|---:|---:|---|
| **Translated guest code + `dbt_shared_routines`** | **1,184 ms** | **59.4%** | `libxul.so` (~39%), `libscudo` (~5%), `glib`/`gio`/`gtk` (~5%), `ld-musl` (~2.5%), SpiderMonkey JIT (~2%), `dbt_shared_routines` (~3.3%) |
| **DBT template materialization, write, link & icache sync** | **~342 ms** | **17.2%** | `write_block` (108 ms, incl. 20 ms page faults), `sync_written`/`dbt_sync_all` (102 ms, incl. 21 ms kernel `__pi_caches_clean_inval_pou`), `dbt_link_block` (66 ms), `dbt_template_fetch` (59 ms, incl. 16 ms `memcmp`) |
| **DBT live translation (`prepare` excl. `template_fetch`)** | **~203 ms** | **10.2%** | `dbt_translate_insn` (135 ms), `dbt_plan_group` (45 ms), `dbt_template_store` (17 ms) — caused by 44.6% Parent `libxul.so.dbt` hit rate (#9) |
| **`Mm::sync_except` (`record_disk_sources` + `CodeGroup`)** | **98 ms** | **4.9%** | `Mm::record_disk_sources` (77 ms: `HashMap::retain` 31 ms, `HashMap::insert` 20 ms, `SipHasher`), `exec_split` / `CodeGroup::admit_strict` (~21 ms) |
| **`task::load_disk` (`read_for_load`)** | **77 ms** | **3.9%** | `appine_dbt_import_templates` (44 ms, incl. 11 ms page faults), `read_image` (27 ms `sys_read` + 4 ms `sys_munmap` = 31 ms) |
| **All other Appine kernel syscalls (VFS, SQLite, futex, IPC)** | **~35 ms** | **1.8%** | `syscall::dispatch` (133 ms) minus `Mm::sync_except` (98 ms); total host kernel time is 8.3% (166 ms: page faults 93 ms, `read_image` 31 ms, icache 21 ms, other 21 ms) |

*(The remaining ~240 ms wall-time gap is main-thread off-CPU wait on sibling threads/processes, primarily during the `800–1000 ms` `forkserver` spawn window and `2000–2200 ms` initial render.)*

---

### 8. Kernel / Memory: Anonymous SpiderMonkey JIT `mprotect` Triggers Full `Mm::record_disk_sources` and `CodeGroup` Scans

**Severity**: High (~85–95 ms wasted on Parent main thread during `WARM_STARTUP` and `COLD_STARTUP`)
**Status**: Resolved (`ExecChanges` separating `full` file/vDSO changes from incremental `private` deltas + `CodeGroup::apply_private_changes`)
**Modules**: `kernel/mm`, `kernel/mmu`, `kernel/dbt-cache` (`core/kernel/src/mm.rs`)

A 200 ms timeline of `WARM_STARTUP` showed `Mm::sync_except` (**98 ms** in `WARM_NOMAP`, **92 ms** in `PERF_COLD`) firing steadily throughout `t = 400–2600 ms`, long after `ld-musl` finishes mapping shared libraries in the first 200 ms:

- **Root cause**: Every anonymous SpiderMonkey JIT W^X `mprotect` flip on `[anon:js-executable-memory]` sets `self.exec_changed = true` (`core/kernel/src/mm.rs`). On the subsequent `Mm::sync_except`:
  1. `check_code_group()` calls `self.exec_split()` (iterating the full ~3,000-VMA `BTreeMap`, plus reading/comparing the 4 KiB vDSO image) and `group.admit_or_demote()` -> `admit_strict()` (~21 ms).
  2. `record_disk_sources(true)` skips its `group.members.get() > 1` early-out (`mm.rs:2061-2072`) because Firefox's Parent process is a **1-member `CodeGroup`** (its forked children live in `forkserver`'s group). It then scans all ~3,000 VMAs again, collects all ~120 file-backed `DiskSource`s into a fresh `Vec`, and runs `HashMap::retain` + `SipHasher` **twice** (`group.record_disk_sources` and `cache.record_sources`) — spending **77 ms** even though **zero file-backed executable mappings changed**.
- **Resolution**:
  - Replaced `Mm::exec_changed: bool` with `Mm::exec_changes: ExecChanges` (`full: bool` for file-backed `Backing::PrivateFile` and vDSO-overlapping executable changes plus rare growths/moves/OOM rollbacks; `private: Vec<PrivateExecChange>` with `Added(u64, u64)` / `Removed(u64, u64)` recorded by `Mm::protect`, `Mm::munmap`, and `Mm::insert_vma` for non-vDSO `Backing::Anonymous` / `Backing::Shared` VMAs when grouped, keeping `code_ranges` JIT invalidation and `dirty` permission-loss shootdowns unchanged).
  - Added `CodeGroup::apply_private_changes` (`add_claim` coalescing and `remove_claim` splitting) so non-conflicting private `PROT_EXEC` flips update `group.claims` in place (zero VMA scans, zero vDSO reads, zero allocations after initial capacity) and skip `exec_split()`, `admit_or_demote()`, and `record_disk_sources(true)`. Any added private range overlapping `group.ranges` falls back cleanly to the full `check_code_group()` + `record_disk_sources(true)` path without mutating `claims`.
- **Measured A/B on headless Firefox 160.0 (`/ltp/ff-prof-w4/store` ext4 copy, identical `--release --no-default-features` frame-pointer builds, baseline `ecf685fc` vs. post-#8):**
  - **`WARM_FRESH` (4x alternating uninstrumented A/B)**: `ready` **1,639–1,829 ms** (mean **1,751 ms**) -> **1,566–1,700 ms** (mean **1,638 ms**, **-113 ms / -6.5%**); `window` **1,351–1,516 ms** (mean **1,439 ms**) -> **1,269–1,403 ms** (mean **1,341 ms**, **-98 ms / -6.8%**).
  - **`PERF_WARM` (unbiased `perf record -F 999 -e cpu-clock -g`, no `APPINE_PERF_MAP`)**: `ready` **1,701 ms -> 1,575 ms (-126 ms / -7.4%)**, `window` **1,380 ms -> 1,261 ms (-119 ms)**; total CPU samples across all threads **2,399 -> 2,205 (-194 ms / -8.1%)**.
  - **Parent main-thread `Mm::sync_except` breakdown**: total `Mm::sync_except` **70 ms -> 6 ms (-91.4%)**, post-`ld-musl` (`t > 200 ms`) **68 ms -> 2 ms (-97.1%)**, `Mm::record_disk_sources` **56 ms -> 4 ms (-92.9%)**, `DbtDiskCache::record_sources` **13 ms -> 0 ms**, `Mm::exec_split` + `CodeGroup::admit*` **12 ms -> 1 ms**, `CodeGroup::apply_private_changes` **0 samples (< 1 ms)**, `syscall::dispatch` **102 ms -> 41 ms (-59.8%)**.

---

### 9. Tier 1 DBT Persistence: Parent Shutdown Flush Leaves `libxul.so.dbt` at 44.6% Startup Coverage

**Severity**: High (~150–200 ms of avoidable live translation on every `WARM_STARTUP`)
**Status**: Resolved (capacity-flush tag-0 block retention in `d->flushed_*`, `from_disk` template-delta export/dedup import, lifted `256 MiB` `.dbt` / `524,288`-block / `512 MiB` template arena limits)
**Modules**: `kernel/dbt-cache`, `engine/dbt` (`core/kernel/src/dbt_cache.rs`, `core/engine/include/appine/engine.h`, `core/engine/src/lib.rs`, `core/engine/src/c/{dbt_internal.h,dbt.c,dbt_cache.c,dbt_disk.c}`)

Even after multiple warm launches at steady state, `WARM_FRESH` / `WARM_NOMAP` still live-translated **~45–49%** of blocks (`280k–357k` non-shared blocks), spending **~203 ms** in `prepare` (`dbt_translate_insn` 135 ms, `dbt_plan_group` 45 ms, `dbt_template_store` 17 ms). Comparing the steady-state `libxul.so.dbt` (`eabada65...dbt`: `85.37 MiB`, `168,047` entries, `54.22 MiB` host bytes) directly against `warm_startup.perf.map` exposed the exact gap:

| Process Arena | Unique `libxul.so` PCs | Present in `.dbt` | Hit Rate | Missing PCs |
|---|---:|---:|---:|---:|
| **Firefox Parent** | 326,452 | 145,760 | **44.6%** | **180,692** |
| **`forkserver` group** | 150,938 | 129,018 | **85.5%** | 21,920 |
| **Union (`Parent ∪ forkserver`)** | 351,304 | 165,006 | 47.0% | 186,298 |

- **Root cause**:
  1. **Shutdown code-cache flush wipes Parent's `d->table` before export**: Parent's code cache reaches `112.0 MiB` at `PHASE:READY` (zero mid-startup flushes), then crosses `128.0 MiB` (`432,413` blocks) during Firefox shutdown and triggers `flush_world()`, leaving only `~84,718` post-flush `libxul.so` blocks in Parent's `d->table` at `Mm::drop`.
  2. **Growth-threshold lockout**: Because `forkserver` never flushes, it persists `168,047` content-heavy blocks. On every subsequent Parent exit, `space.source_block_counts()` sees `~85k < threshold (168k + growth_step 42k = 210k)` (`dbt_cache.rs:562-601`), so **Parent's 180,692 UI/GTK/startup blocks are never exported** — even though they remain intact in the global template arena across `flush_world()`. Additionally, `loaded` summed template-imported `attempt.installed` entries alongside eagerly prewarmed entries, and multi-process working sets smaller than `known + growth_step(known)` could never merge genuinely uncached blocks.
  3. **96 MiB host-byte / 128 MiB image cap on template-import-only libraries**: The full `Parent ∪ forkserver` union (`351k–363k` blocks) spans `~112 MiB` of host code (`~177 MiB` in v1 `.dbt` layout), exceeding `DISK_MAX_HOST_BYTES = 96 MiB` (`dbt_disk.c:407`) and `APPINE_DBT_DISK_MAX_BYTES = 128 MiB`. That 96 MiB host-byte cap only protected eager `prewarm` into a 128 MiB `d->cache` (already bounded by `verify_guest` headroom); libraries `> 16 MiB` are template-imported on demand and never prewarmed wholesale.
- **Resolution**:
  - **Capacity-flush block retention (`dbt_internal.h`, `dbt.c`, `dbt_cache.c`, `dbt_disk.c`)**: Added compact 16 B `struct flushed_block` records (`flushed_items`/`flushed_slots`, lazily `dbt_zalloc`'d on demand with zero `malloc` under `appine_guard_run`). In `flush_world()`, pure capacity flushes (`!(flush_flags & DBT_FLUSH_WANTED)`) snapshot live tag-0 block keys (`pc`, `nguest`, `words_hash`, `fast_loop`, `trace_head`, `from_disk`) before `dbt_flush_locked()`, while explicit/invalidation-driven flushes (`DBT_FLUSH_WANTED`) discard them. `dbt_invalidate_locked`, `retire_outside_locked`, and `appine_dbt_set_memops` prune invalidated flushed entries, and `appine_dbt_free`/`release` unmap them before pooling. `block_count`, `source_block_count(s)`, `source_persist_counts`, `has_source_blocks`, and `export_source`/`export_new_source` include non-shadowed flushed entries via `dbt_disk_template_by_hash`.
  - **`from_disk` tracking & template-delta persistence (`dbt_internal.h`, `dbt_cache.c`, `dbt_disk.c`, `lib.rs`, `dbt_cache.rs`)**: Tagged imported/prewarmed templates and blocks with `from_disk` (0 extra bytes in 56 B `struct template` and 32 B `struct block`). Added `DbtSpace::source_persist_counts` (`(total, new)`) and `DbtSpace::export_new_source` (`!from_disk` delta export). In `DbtDiskCache`, separated `Attempt::template_import_gen` from prewarmed `loaded` sums, capped genuinely uncached template-delta growth at `TEMPLATE_GROWTH_MAX_BLOCKS = 8,192` when `dbt_template_generation()` is unchanged, and added single-pass template-byte tallying in `validate()` plus an 8-entry `dbt_template_has_exact` probe in `appine_dbt_import_templates` to deduplicate in-process re-imports without hurting fresh-start import latency.
  - **Lifted template-import-only limits (`engine.h`, `dbt_internal.h`, `dbt_cache.c`, `dbt_disk.c`, `dbt_cache.rs`)**: Removed `DISK_MAX_HOST_BYTES = 96 MiB` from export/merge (`verify_guest` still enforces `PREWARM_HEADROOM_WORDS` on direct prewarm), raised `APPINE_DBT_DISK_MAX_BYTES` / `MAX_IMAGE_BYTES` / `MAX_PENDING_BYTES` `128 -> 256 MiB`, `KEEP_MAX_BLOCKS` `393,216 -> 524,288`, and demand-paged `TEMPLATE_BYTES` `256 -> 512 MiB` so a full `~177–256 MiB` `.dbt` import plus live translations never triggers a mid-startup template-arena reset.
- **Measured A/B on headless Firefox 160.0 (identical empty-`dbt-cache` cold-to-warm copies of `/ltp/ff-prof-w4/store` on VM-local ext4, `--release --no-default-features` frame-pointer builds, baseline `0c910c0f` vs. post-#9)**:
  - **Cold-to-warm `.dbt` convergence**: From an empty `dbt-cache` + fresh Firefox profile (`flushes=1`), baseline persisted only `12.22 MiB` (`28,551` entries) on cold launch and locked at **`82.93 MiB` (`161,895` entries, `52.72 MiB` host)** after warm launch; post-#9 persisted **`172.62 MiB` (`353,916` entries, `109.28 MiB` host)** on the very first cold launch and converged to **`176.85 MiB` (`363,267` entries, `111.95 MiB` host)** with zero `mtime` churn across all 4 subsequent warm runs.
  - **`libxul.so.dbt` PC coverage (`APPINE_PERF_MAP=1`)**: Parent **`43.4% -> 99.2%`** (`180,577 -> 2,416` misses, **-98.7%**), `forkserver` **`91.1% -> 98.3%`** (`12,053 -> 1,945` misses), Union **`46.3% -> 98.7%`** (`183,434 -> 4,268` misses).
  - **`WARM_FRESH` (4x alternating uninstrumented A/B)**: `ready` **1,818–2,047 ms** (mean **1,896 ms**) -> **1,613–1,725 ms** (mean **1,684 ms**, **-213 ms / -11.2%**); `window` **1,426–1,666 ms** (mean **1,535 ms**) -> **1,328–1,425 ms** (mean **1,386 ms**, **-148 ms / -9.7%**); non-shared live-translated blocks **200k–286k -> 31k–33k (-85–89%)**; mean `VmRSS` **1,012 -> 992 MiB** (`RssAnon` **548 -> 518 MiB**).
  - **Unbiased `perf` (`-F 999 -e cpu-clock -g`, no `APPINE_PERF_MAP`)**: total CPU samples across all threads **2,602 -> 2,285 (-317 ms / -12.2%)**; Parent main-thread `live_translate` **176 ms -> 43 ms (-133 ms / -75.6%)** (`dbt_translate_insn` **117 ms -> 14 ms, -88.0%**), while synchronous `task::load_disk` rose from **105 ms -> 170 ms** (`read_image` `29 -> 57 ms`, `import_templates` `43 -> 71 ms`) as `libxul.so.dbt` grew `82.9 -> 176.9 MiB`, directly enlarging the payoff of Wave 4 #10 (`170 ms`) and #11 (`215 ms`).
  - **Non-GUI & correctness verification**: `appine-bench` geomean **1.41x** (`sha256 1.05x`, `lz 1.97x`, `sort 1.48x`, `crc32 1.00x`, `vm 1.80x`), `appine-lockstep --iterations 200000` (Default & Go, 0 mismatches), `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings), macOS `cargo check -p appine-engine`, and engine/kernel/rootfs/wayland suites including new capacity-flush and template-delta unit tests.

---

### 10. Kernel / DBT Cache: Synchronous `read_to_end` Copy and Demand-Zero Template Import in `task::load_disk`

**Severity**: Medium-High (~170 ms on Parent main thread post-#9 on 175–177 MiB `libxul.so.dbt`, plus ~180 MiB permanent / ~355 MiB peak `RssAnon`)
**Status**: Resolved (read-only `mmap` `DbtCacheImage`, zero-copy mapped template store with single-pass L1-fused streaming XXH64 + open-addressed offset index, and async background `"appine-dbt-load"` worker)
**Modules**: `kernel/dbt-cache`, `engine/dbt`, `kernel/boot` (`core/kernel/src/{dbt_cache.rs,machine.rs}`, `core/engine/include/appine/engine.h`, `core/engine/src/lib.rs`, `core/engine/src/c/{dbt_internal.h,dbt_cache.c,dbt_disk.c}`)

During the first 200 ms of `WARM_STARTUP`, Parent's main thread spent **77 ms** (pre-#9, 85 MiB `libxul.so.dbt`) rising to **170 ms** (post-#9, 175–177 MiB `libxul.so.dbt`) synchronously inside `task::load_disk` -> `DbtDiskCache::read_for_load`:

- **`read_image` anonymous copy (`31 -> 57 ms`)**: `core/kernel/src/dbt_cache.rs` allocated a 175+ MiB anonymous `Vec<u8>`, copied the entire `.dbt` file from Linux page cache via `read_to_end`, and `munmap`ped it immediately after import.
- **`appine_dbt_import_templates` copy & faults (`44 -> 71 ms`, plus validation/checksum)**: Ran two separate passes over the full buffer (`checksum` then `valid_entry`), then held `dbt_template_lock_all()` while faulting ~45,000 zero pages in the anonymous 512 MiB `templates.arena` and copying all 175+ MiB of records into permanent `RssAnon` (counting directly against Android LMK and Appine's `oom::app_memory`).
- **Startup overlap window**: Timeline analysis of `warm_nomap.script.txt` showed `libxul.so` is mapped at `t ≈ 13 ms`, followed by a **~265 ms** window before `libxul.so`'s main execution burst — leaving other CPU cores idle throughout. *(2026-12-19 D8-a probe correction in `docs/dbt-cold-start-directions.md`: direct `LD_PRELOAD` `dlopen()` timing and `warm_map.perf.map` attribution showed `ld-musl` `dlopen`+relocations across all 90 libraries account for only `~39–42 ms` [`~19–22 ms` `dynlink.c` JIT CPU]; the remainder of that `~265 ms` window is GTK3/GLib initialization and early `libxul.so` startup.)*
- **Resolution**:
  - **Read-only `mmap` & zero-copy engine buffer (`engine.h`, `dbt_disk.c`, `lib.rs`, `dbt_cache.rs`)**: Added `appine_dbt_mmap_ro` / `appine_dbt_munmap_ro` and `DbtCacheImage::from_trusted_file` (`PROT_READ`, `MAP_PRIVATE` file mapping) plus zero-copy `EngineBuf` for exported/merged buffers, switching `read_image()` off `Vec::with_capacity` + `read_to_end`.
  - **Zero-copy mapped template store & single-pass validation (`dbt_internal.h`, `dbt_cache.c`, `dbt_disk.c`, `engine.h`, `lib.rs`)**: Added up to `MAX_MAPPED_TEMPLATE_IMAGES = 16` `struct mapped_template_image` slots inside `templates`, each holding the read-only file `mmap` (`RssFile`) and a compact `dbt_zalloc`'d open-addressed 32-bit byte-offset `slots[]` table (4 MiB for 363k entries at 34.6% load vs. ~185 MiB `RssAnon`). Replaced two-pass `checksum` + `valid_entry` with L1-fused 64 KiB streaming `xxh64_stream` validation and lock-free `slots[]` index construction inside `appine_dbt_import_mapped_templates`, publishing atomically under `dbt_template_lock_all()` in `< 1 us` (aborting cleanly with `StaleGeneration` if `templates.generation` changed during validation, e.g. on OOM trim, and freeing detached/replaced mappings via `munmap` outside all locks). Updated `dbt_template_fetch` to probe `mapped[]` first (under `template_lock(pc)`, pre-filtered by conservative `[mapped_lo, mapped_hi)`, setting `p->from_disk = true`), updated `export_source*` (`dbt_disk_find_template*`) to read both anonymous and mapped templates, and wired `dbt_template_trim()` / `dbt_template_clear(false)` to detach and `munmap` all mapped images and index tables.
  - **Async background mapped-template loader (`dbt_cache.rs`, `machine.rs`)**: For `> PREWARM_MAX_IMAGE_BYTES (16 MiB)` images not yet in `imported`, `read_for_load()` registers `ImportedEntry::InFlight(Arc<AsyncTemplateLoad>)` and spawns an `"appine-dbt-load"` worker thread running `import_dbt_mapped_templates(..., Some(cur_gen))`, returning `LoadedPayload::TemplatesAsync` immediately to Parent's main thread. Concurrent readers deduplicate onto the same `InFlight` handle; completion promotes `InFlight -> Ready` (guarded by `Arc::ptr_eq` against concurrent publishes), records `persisted`, and refreshes 24h LRU `mtime` off-BKL; `install_loaded` / `enqueue_persist` resolve `Attempt::async_import` non-blockingly; `Machine::drop` and `DbtDiskCache::drop` join `bg_loads` via `wait_background_loads()` without self-join risk (workers only capture `Arc` clones of `imported`, `pending`, and `read_only`).
- **Measured A/B on headless Firefox 160.0 (matched empty-`dbt-cache` cold-to-warm converged copies of `/ltp/ff-prof-w4/store` on VM-local ext4, 175–177 MiB `libxul.so.dbt`, `--release --no-default-features` frame-pointer builds, baseline `df62dd86` vs. post-#10)**:
  - **`WARM_FRESH` (4x alternating uninstrumented A/B)**: `ready` **1,961.7–2,154.6 ms** (mean **2,055.4 ms**) -> **1,823.9–1,961.1 ms** (mean **1,874.0 ms**, **-181.4 ms / -8.8%**); `window` **1,559.0–1,757.5 ms** (mean **1,654.1 ms**) -> **1,444.3–1,552.6 ms** (mean **1,479.9 ms**, **-174.2 ms / -10.5%**); `non_shared` blocks unchanged (`41k–46k` vs `42k–49k`, confirming background validation finishes before `libxul.so` execution begins); zero `.dbt` `mtime` churn across all 4 runs.
  - **`COLD` profile + warm `.dbt` (2x alternating A/B)**: `ready` **2,504.4–2,578.2 ms** (mean **2,541.3 ms**) -> **2,339.1–2,341.6 ms** (mean **2,340.4 ms**, **-201.0 ms / -7.9%**); `window` **2,021.4–2,072.6 ms** (mean **2,047.0 ms**) -> **1,841.0–1,846.0 ms** (mean **1,843.5 ms**, **-203.5 ms / -9.9%**); back-to-back warm `ready` **1,906.8–1,940.6 ms** (mean **1,923.7 ms**) -> **1,756.0–1,759.8 ms** (mean **1,757.9 ms**, **-165.8 ms / -8.6%**).
  - **Anonymous memory & OOM-trim reclamation (`WARM_FRESH` 4x mean)**: `RssAnon` at `PHASE:READY` **559.7 -> 372.0 MiB (-187.8 MiB / -33.5%)** (`COLD` `RssAnon` **732.3 -> 531.7 MiB, -200.6 MiB**); post-exit `RssAnon` **367.1 -> 121.4 MiB (-245.7 MiB / -66.9%)**; after `Machine::trim_memory()`, `RssFile` drops **341.3 -> 9.4 MiB** (100% of the mapped 177 MiB `libxul.so.dbt` reclaimed) and `RssAnon` drops to **24.3 MiB** (vs. 49.4 MiB baseline).
  - **Non-GUI & correctness verification**: `appine-bench` geomean **1.41x** (`sha256 1.08x`, `lz 1.89x`, `sort 1.49x`, `crc32 1.02x`, `vm 1.83x`), `appine-lockstep --iterations 200000` (Default & Go, 0 mismatches), `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings), macOS `cargo check -p appine-engine`, `appine-engine` (178 passed, incl. `mapped_templates_fetch_export_replace_stale_gen_and_trim`), `appine-kernel` `dbt_cache::` (25 passed, incl. `async_mapped_template_import_dedup_lru_rejection_and_teardown`) + `oom::` (17 passed), `rootfs` (75 passed), `wayland` (35 + 1 passed), and workspace tests (only the unrelated pre-existing Tier 0 `/work` virtiofs `store_relatime` drift flake failed).

---

### 11. Tier 1 DBT Engine: Per-Block Template Materialization, `sync_written` Broadcasts, and Redundant `memcmp` Verification

**Severity**: High (~100–180 ms+ out of 342 ms main-thread template materialization overhead)
**Status**: Resolved (verified immutable-source `memcmp` elision, direct zero-double-copy mapped `.dbt` staging, bounded `K = 8` unconditional + same-page linear-fallthrough batching, branchless `d->routines[16]` relocations, `dbt_table_find_locked` without `LDAR` under `d->lock`, `IDC == 1` `dsb ishst`, and hoisted `dbt_trace_trampoline_locked` budget gate)
**Modules**: `engine/dbt`, `engine/dbt-opt`, `engine`, `kernel/mmu` (`core/engine/include/appine/engine.h`, `core/engine/src/lib.rs`, `core/engine/src/c/{internal.h,dbt_internal.h,dbt.c,dbt_cache.c,dbt_routines.c,dbt_trace.c}`, `core/kernel/src/mm.rs`)

Because `libxul.so` (`> 16 MiB`) materializes blocks one by one on demand, Parent's main thread executed **~300k–430k individual block materializations** during startup, spending **342 ms (17.2%)** (324 ms on the `709bd83d` baseline):

- **`sync_written` / `dbt_sync_all` (`91–102 ms`)**: On this ARM64 host (`CTR_EL0 = 0x9444c004`: `IDC = 1, DIC = 0, IminLine = 64`), every single block executed `dsb ish` + `ic ivau` + `dsb ish` + `isb` (`67–73 ms` user-space) plus kernel RX page faults (`__pi_caches_clean_inval_pou`).
- **`write_block` (`95–108 ms`) + `dbt_link_block` (`66–67 ms`) + `dbt_template_fetch` (`59–60 ms`)**: Included `33 ms` of `libc` `memcmp` re-verifying guest instruction bytes on every template hit even for verified immutable ELF mappings (faulting ~40 MiB of guest ELF `.text` into `RssFile`), `14 ms` of `find_live_block` inside `dbt_trace_trampoline_locked` even after `TRACE_TRAMP_MAX` was reached, double-copying mapped `.dbt` host/reloc/link payloads through `t->scratch`/`prep`, `LDAR`-serialized `dbt_table_find_for` probes inside locked `dbt_link_block`, and per-block `dbt_run` dispatch / `d->lock` overhead (`exits_chain = 462k–534k`).
- **Resolution**:
  - **Verified immutable source registration & `memcmp` elision (`engine.h`, `lib.rs`, `dbt_internal.h`, `dbt.c`, `dbt_cache.c`, `mm.rs`)**: Added `appine_dbt_set_immutable_sources` / `DbtSpace::set_immutable_sources` wired from `Mm::record_disk_sources` and `CodeGroup::admit_or_demote` (only read-only, never-written `PrivateFile` mappings with trusted `v.content` outside the 2 s racy window and no RWX file overlap; `clip_file_mappings` marks `exec_changes.mark_full()` when truncating a trusted executable VMA). Stored sorted non-overlapping `struct immutable_sources` with atomic `valid[]` bitmasks cleared lock-free on overlapping `dbt_invalidate_locked` (`taint_immutable_locked` + `dbt_advance_inval_seq`, zero `malloc` inside `appine_guard_run`). Mapped `.dbt` hits matching an untainted immutable source skip guest-word `memcmp` in `template_fetch_mapped` and `valid_prep` while still verifying live MMU `PROT_EXEC` via `exec_span_view` (preserving precise instruction faults on unmapped pages and page-1 checks on cross-page fast loops).
  - **Direct mapped `.dbt` staging + bounded zero-bloat batching (`dbt_internal.h`, `dbt_cache.c`, `dbt.c`)**: Added `install_mapped_direct` + `dbt_mapped_stage_direct` (pre-filtered lock-free by `mapped_might_contain` + `immutable_source_contains`), staging verified mapped `.dbt` host code straight into `rw(d, code)` under canonical `d->lock` -> single `template_lock(pc)` order without bouncing through `t->scratch` or `p->relocs`, and linking non-batched hits directly from raw `.dbt` bytes (`dbt_link_block_raw`). Unified bounded `K = 8` (`TEMPLATE_BATCH_MAX = 8`, `4096`-word host cap, 2 MiB cache-headroom guard) batching across both mapped direct staging and anonymous `collect_template_batch`: expands only strictly unconditional blocks (`!has_cond && nlinks <= 2` `B`/`BL`/fallthrough, excluding merged conditional error stubs) and same-page linear fallthroughs (`pc + nguest * 4`) of conditional blocks (never taken cold branches), linking batch peers mutually in L1 before `d->table` (and preserving `dbt_trace_trampoline_locked` profiling on intra-batch non-`fast_loop` back-edges) and amortizing one `sync_written` broadcast per batch.
  - **Hot-path micro-optimizations (`internal.h`, `dbt_internal.h`, `dbt_routines.c`, `dbt_cache.c`, `dbt.c`, `dbt_trace.c`)**: Downgraded pre-`ic ivau` `dsb ish` -> `dsb ishst` when `CTR_EL0.IDC == 1` in `sync_code_ranges`; replaced the 14-case `routine(d, to)` switch with a branchless `d->routines[16]` table; added `dbt_table_find_locked` (plain loads under `d->lock`) removing `LDAR` probe serialization from `dbt_link_block` and locked batch lookups; hoisted the `tramps >= TRACE_TRAMP_MAX` / cache-room check above `find_live_block` in `dbt_trace_trampoline_locked`.
- **Measured A/B on headless Firefox 160.0 (matched empty-`dbt-cache` cold-to-warm converged copies of `/ltp/ff-prof-w4/store` on VM-local ext4, 174–175 MiB `libxul.so.dbt`, `--release` frame-pointer builds, baseline `709bd83d` vs. post-#11)**:
  - **`WARM_FRESH` (6x alternating uninstrumented A/B)**: `ready` **1,817.7–1,993.3 ms** (mean **1,908.6 ms**, median **1,910.7 ms**) -> **1,826.4–1,862.5 ms** (mean **1,842.2 ms**, **-66.4 ms / -3.5%**; median **1,838.4 ms**, **-72.3 ms / -3.8%**); `window` mean **1,494.2 -> 1,469.2 ms (-25.0 ms)**; `exits_chain` mean **491,740 -> 261,326 (-46.9%)**; `blocks` mean **496,543 -> 513,725** (`flushes = 1`); `VmRSS` **1,021.4 -> 975.1 MiB (-46.3 MiB)**; `RssFile` **340.4 -> 298.7 MiB (-41.7 MiB / -12.2%)**; `RssAnon` **362.1 -> 359.8 MiB**.
  - **`COLD` profile + warm `.dbt` (3x alternating A/B)**: `ready` mean **2,394.9 -> 2,369.3 ms (-25.5 ms**, median **2,409.1 -> 2,370.8 ms, -38.3 ms**); `window` mean **1,908.4 -> 1,889.2 ms (-19.2 ms)**; `exits_chain` **679,683 -> 368,911 (-45.7%)**; `VmRSS` **1,194.1 -> 1,166.9 MiB (-27.2 MiB)**; `RssFile` **353.8 -> 322.7 MiB (-31.1 MiB)**.
  - **Unbiased `perf` (`guest-7` Parent main thread, `709bd83d` vs. post-#11)**: `sync_written` **91 -> 48 ms (-47.3%)** (self **67 -> 30 ms, -55.2%**), `memcmp` **33 -> 0 ms (-100%)**, `find_live_block` **14 -> 0 ms (-100%)**, `dbt_link_block` (+ `dbt_link_block_raw`) **67 -> 52 ms (-22.4%)** (self **45 -> 32 ms, -28.9%**).
  - **Non-GUI & correctness verification**: `appine-bench` geomean **1.40x** (`sha256 1.05x`, `lz 1.89x`, `sort 1.49x`, `crc32 1.02x`, `vm 1.81x`), `appine-lockstep --iterations 200000` (Default & Go, 0 mismatches), `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings), macOS `cargo check -p appine-engine`, `appine-engine` (199 passed, incl. `immutable_mapped_direct_staging_batching_revocation_and_multithreaded_races`), `appine-kernel` `dbt_cache::` (25 passed), `rootfs` (75 passed), `wayland` (1 passed), and workspace tests (only the unrelated pre-existing Tier 0 `/work` virtiofs `store_relatime` drift flake failed).

---

### Post-Wave 4 Full-Scenario Re-measurement and Unbiased Startup Profile (`1195f1fd`)

After all four Wave 4 items (#8–#11) landed in `1195f1fd`, we ran a unified full-scenario benchmark on a fresh VM-local ext4 store copy (`/ltp/ff-prof-w5/store`, starting from empty `dbt-cache` to verify first-pass convergence) using a clean `--release --no-default-features` build (no frame pointers), followed by an unbiased `perf record -F 999 -e cpu-clock -g --call-graph fp` capture (`warm_nomap`, without `APPINE_PERF_MAP=1`) and a guest-symbol attribution capture (`warm_map2`, with `APPINE_PERF_MAP=1`) on a frame-pointer + debuginfo release build.

**Clean release full-scenario measurements (`1195f1fd`, `/ltp/ff-prof-w5/store`, isolated fresh process per pass):**

- **`PASS1_COLD_EMPTY`** (empty `dbt-cache`, fresh profile): `window` **2,601.2 ms**, `ready` **3,263.0 ms**, `VmRSS` **1,229.3 MiB** (`RssAnon` 731.5 MiB); first pass converged `libxul.so.dbt` to **174 MiB** (total `dbt-cache` 234 MiB; grew to 222 MiB / 286 MiB total after interactive SWGL blocks).
- **`COLD_WARM_DBT`** (2x fresh profile, steady-state `.dbt`): `window` **2,054.1–2,069.5 ms** (`2,151.4 ms` on Pass 2), `ready` **2,561.2–2,577.4 ms** (`2,684.0 ms` on Pass 2), `VmRSS` **1,238.6–1,257.2 MiB**, `RssAnon` **521.9–537.7 MiB** (`post_trim` `VmRSS` **53.4–69.5 MiB**).
- **`PASS3_WARM_FRESH`** (4x isolated fresh processes, warm profile + steady-state `.dbt`): `window` **1,287.6–1,331.5 ms** (mean **1,312.3 ms**), `ready` **1,620.8–1,676.2 ms** (mean **1,643.1 ms**), `VmRSS` **1,022.1–1,037.4 MiB**, `RssAnon` **354.4–361.9 MiB**, `RssFile` **352.0–361.0 MiB**, `RssShmem` **314.0–316.0 MiB**; `blocks` **484k–494k** (`shared` **440k–449k**, `non_shared` **43k–47k**, `exits_chain` **244k–250k**, `flushes = 1` on shutdown); `post_trim` `VmRSS` dropped to **35.1 MiB** (`RssAnon` 25.6 MiB, `RssFile` 9.4 MiB) once all children exited.
- **`PASS4_MULTITAB_4`** (4 tabs, warm profile): `window` **1,211.9 ms**, `ready` **1,639.9 ms**, `VmRSS` **1,328.5 MiB**, `RssAnon` **642.1 MiB**, `RssFile` **376.5 MiB**, `RssShmem` **309.8 MiB** (`post_trim` `VmRSS` **51.4 MiB**).
- **Interactive (`WARM_INTERACTIVE`, warm profile)**:
  - `SMALL_ANIM` (2 s post-load settle): **53.7–54.6 fps** (`p50=16.7–16.8 ms`, `p95=28.7–31.6 ms`, `j33=8`, `max=119.8–126.3 ms`, overlapping two Firefox delayed background child-process spawns / `CodeGroup` range demotions ~4 s after start).
  - `FULL_ANIM`: **22.8–24.7 fps** (`p50=35.7–48.6 ms`, `max=66.8–96.0 ms` in clean runs; 2 of 4 settled runs observed a single ~450 ms frame stall lowering those 3.5 s windows to 21.0–21.3 fps). Dedicated `perf` over `FULL_ANIM` (`4,056` samples) confirmed `Renderer` accounts for **82.2%** of CPU (`3,335` samples) with **93.5%** of all phase samples inside translated JIT code and zero `flush_world` hits during steady rendering.
  - `SCROLL`: **57.8–59.3 fps** (`p50=16.7–16.8 ms`, `p95=18.9–22.8 ms`, `j33=1–2`).
  - `TYPING`: commit latency **p50=3.5–4.8 ms**, `p95=4.5–7.5 ms`, `max=6.4–22.9 ms` (VSync-aligned **p50=14.3–16.6 ms**, `p95=35.1–43.5 ms`).

**Unbiased Parent main-thread (`guest-5`) 100% CPU budget (`ca867e02` Post-Wave 3 vs. `1195f1fd` Post-Wave 4, no `APPINE_PERF_MAP=1`):**

| Bucket | Post-Wave 3 (`ca867e02`) | Post-Wave 4 (`1195f1fd`) | Delta | Share at `1195f1fd` |
|---|---:|---:|---:|---:|
| **Translated guest code + `dbt_shared_routines`** (incl. JIT/runtime page faults) | 1,184 ms (59.4%) | **1,049 ms** (976 ms user + 73 ms faults) | -135 ms | **72.3%** |
| **DBT template materialization, link, icache sync & `dbt_run` dispatch** | ~342 ms (17.2%) | **253 ms** (206 ms stage/link/sync + 47 ms `dbt_run`) | -89 ms | **17.4%** |
| **DBT live translation** (`dbt_translate_insn`, `dbt_plan_group`, etc.) | ~203 ms (10.2%) | **36 ms** | **-167 ms (-82%)** | **2.5%** |
| **`task::load_disk`** (`<= 16 MiB` sync prewarm; `libxul.so` is 0 ms async) | 77 ms (3.9%) | **29 ms** (23 ms `prewarm_validated`) | **-48 ms (-62%)** | **2.0%** |
| **`Mm::sync_except`** (`record_disk_sources` + `CodeGroup`) | 98 ms (4.9%) | **13 ms** | **-85 ms (-87%)** | **0.9%** |
| **All other Appine kernel syscalls & runtime** (syscalls, BKL, misc) | ~35 ms (1.8%) | **70 ms** (51 ms syscalls + 19 ms BKL/misc) | +35 ms | **4.8%** |
| **Parent main-thread total CPU** | **1,994 ms** | **1,450 ms** | **-544 ms (-27.3%)** | **100%** |
| **Parent off-CPU wall gap** (`wall - main CPU`) | 241 ms (2,235 ms wall) | **241 ms** (**1,691 ms** wall) | 0 ms | **14.3% of wall** |

**Key findings from the Post-Wave 4 call-graph profile:**

1. **Async mapped template loading (`#10`) is 100% hidden off the critical path**: `appine-dbt-load` validated and indexed the 222 MiB `libxul.so.dbt` in **96 ms CPU** during `t = 48.4..145.6 ms` on a sibling core — finishing well before `libxul.so` executed its first block. The remaining `29 ms` in `task::load_disk` is synchronous `prewarm_validated` for `<= 16 MiB` libraries (`libgtk-3`, `libglib`, `libgio`, etc.).
2. **Guest execution is now 72.3% of Parent's main thread** (guest DSO attribution from `warm_map2`, `1,131` JIT samples): `libxul.so` **59.5%**, `libscudo.so` **8.9%**, `dbt_shared_routines` **6.8%** (predominantly in-cache native-speed `memop_*` primitives at `+0x0ab8..0x1400`, with only ~2–3% in `refill`/`lookup`/`exit_stub`), SpiderMonkey JIT `[anon:js-executable-memory]` **5.5%**, `libgtk-3` / `libglib` / `libgobject` **11.4%**, and `ld-musl` **4.4%**.
3. **Remaining non-guest DBT runtime overhead totals ~253 ms (17.4%)**: `dbt_mapped_stage_direct` **80 ms inc** (`26 ms` self + `27 ms` `libc` `memcpy` + page faults), `dbt_link_block` + `dbt_link_block_raw` **63 ms inc** (`32 ms` self + `10 ms` `dbt_trace_trampoline_locked` + `5 ms` `prof_alloc_or_evict_slot`), `sync_written` / `dbt_sync_all` **51 ms inc** (`36 ms` self + `15 ms` kernel `__pi_caches_clean_inval_pou`), `dbt_run` dispatch **33 ms self** (`244k–250k` `exits_chain`), and `table_rebuild` + `dbt_table_remove` **13 ms** (`table_rebuild` alone faults 6 ms + 3 ms self as `d->table` resizes during startup).
4. **Parent's 241 ms off-CPU wall gap is now 14.3% of startup**: the three longest stalls (`> 15 ms`) trace directly to `forkserver` (`503–528 ms`, 25.1 ms), `glycin-svg` icon-loader subprocess (`548–574 ms`, 26.6 ms), and initial WebRender frame composition on `Renderer` / `WRRenderBackend#0` / `WRSceneBuilder#0` (`1,295–1,323 ms`, 28.8 ms), alongside `file:// Content` (`199 ms` CPU in parallel).

**Wave 5 Assessment (Pareto Outlook):**

All major localized kernel, Wayland, and `.dbt` cache bottlenecks from Waves 1–4 are now resolved. Further gains fall into three distinct tiers:
- **Tier 1 DBT generated-code quality** (Wave 5b #13 — **resolved below**, targeting **72.3%** of startup main thread and **93.5%** of `FULL_ANIM` `Renderer`): instruction-level disassembly of translated `libxul.so` blocks revealed massive block-tail duplication and grouping fragmentation from unfolded forward conditional branches, `if/else` diamonds, early-return guards, and 4 KiB page-boundary splits. Folding these inside single blocks lifted `FULL_ANIM` to **24.6–27.2 fps** (up to **27.9 fps** in settled runs, **+11–14%**) while cutting `WARM` startup by another **~56–70 ms** and eliminating warm-startup capacity flushes.
- **Residual DBT materialization / cache sizing polish** (Wave 5a #12 — **resolved below**): pre-sizing `d->table` for large binaries, 6-bit tagged mapped lookup + single-shard batch staging, and trace trampoline filtering/deferral; empirically refuted shifting `2–16 MiB` `.dbt` libraries off eager prewarm and diagnosed the interactive `FULL_ANIM run=1` ~450 ms stall.
- **Physical Android device verification**: Qualcomm Adreno 740 (`SM-S9110`, Galaxy S23) is now verified below; physical Mali verification remains open from Wave 1 #2.

---

### 12. Wave 5a: Residual DBT Materialization, Tagged Mapped Lookup, Lock-Free Trace-Hint Filtering, and Table Pre-Sizing

**Severity**: Medium (~50–60 ms residual startup overhead in `dbt_mapped_stage_direct`, `dbt_trace_trampoline_locked`, `prof_alloc_or_evict_slot`, locked `dbt_sync_range`, and `table_rebuild`, plus ~1.6 MiB of wasted cold profiling trampolines in Parent's 128 MiB code cache)
**Status**: Resolved (`6-bit` hash tags in `mapped_template_image::slots[]`, single-shard `dbt_mapped_stage_locked` with `hint_m` caching, `no_prof_bloom` + `TRACE_PROF_STAGING` + direct cold-victim disarm + lock-free seqlock `dbt_mapped_trace_hint_allows`, capped `DbtSpace::reserve_table`, and locked `dbt_table_find_locked` in `dbt_disk.c`)
**Modules**: `engine/dbt`, `engine/dbt-opt`, `kernel/dbt-cache` (`core/engine/include/appine/engine.h`, `core/engine/src/lib.rs`, `core/engine/src/c/{dbt_internal.h,dbt.c,dbt_cache.c,dbt_disk.c,dbt_trace.c}`, `core/kernel/src/dbt_cache.rs`)

Disassembling the `1195f1fd` unbiased `warm_nomap` hotspots isolated five specific residual costs:
- **`dbt_mapped_stage_direct` collision probes (`17 ms` self)**: Open-addressed collisions in `mapped_lookup_record()` read `rec_pc` directly from the 211–227 MiB mmap'd `.dbt` file (random DRAM misses), while `install_mapped_direct` re-acquired `template_lock(pc)` and re-checked `immutable_source_matches()` (`LDAR`) for every peer in a batch.
- **`dbt_trace_trampoline_locked` + `prof_alloc_or_evict_slot` + locked `dbt_sync_range` (`~24 ms` + `1.60 MiB` code cache)**: Although `libxul.so.dbt` carried only `40` `RECORD_FLAG_TRACE_HEAD` hints out of `476k` entries, Parent emitted **`26,174` runtime profiling trampolines** (`1.60 MiB`), evicting `25,150` cold slots, walking 26-deep `d->page_head` buckets in `find_live_block` for every candidate, and issuing an extra locked `dbt_sync_range` in `!alone` batches right before unlocked `dbt_sync_all`.
- **`table_rebuild` (`9 ms`)**: `d->table` doubled 8 times (`2^12 -> 2^20`) during large-library startup.
- **`dbt_disk.c` prewarm lookups**: `verify_guest` and `link_batch` used `LDAR`-serialized `dbt_table_find_for` even while holding `d->lock`.

**Resolution:**
- **6-bit tagged mapped slots & single-shard batch staging (`dbt_internal.h`, `dbt_disk.c`, `dbt_cache.c`, `dbt.c`)**: Packed a 6-bit hash tag into the top 6 bits of each 32-bit `m->slots[]` entry alongside the 26-bit 4-byte-aligned record offset (covering `256 MiB`, `_Static_assert`-checked, zero extra RSS) so `mapped_lookup_record()` rejects 98.4% of probe collisions in L1/L2 without touching the mmap'd `.dbt` file. Raised `MAX_MAPPED_TEMPLATE_IMAGES` `16 -> 32`. Refactored `install_mapped_direct` / `dbt_mapped_stage_locked` to hold one `dbt_template_lock_shard(c->pc)` across the entire batch (blocking `dbt_template_lock_all()`) and cache `hint_m` so same-image peers skip `templates.mapped[]` scans and `immutable_source_matches_locked()`.
- **Trace trampoline fast-paths & lock-free hint filtering (`dbt_internal.h`, `dbt_disk.c`, `dbt_cache.c`, `dbt_trace.c`, `dbt.c`)**:
  - Built a 2-hash 1024-bit Bloom filter (`128 B`) of `RECORD_FLAG_TRACE_HEAD` PCs during `appine_dbt_import_mapped_templates` and mirrored hinted images into a seqlock-protected `_Atomic uint64_t` `hint_cache[]` (`dbt_mapped_trace_hint_allows`), rejecting 99.4% of cold unhinted backward edges inside untainted immutable hinted `.dbt` images — both lock-free in `dbt_trace_maybe_trampoline` (skipping `d->lock` completely) and under lock in `dbt_trace_trampoline_locked` (mirroring `dbt_disk.c` prewarm D2 while failing open on unhinted images, revoked/tainted sources, or concurrent updates).
  - Added a 2 KiB `no_prof_bloom[256]` (populated on `b->fast_loop` / `b->trace` publication, cleared on flush/free) so `verified_live` locked callers skip `find_live_block` page-bucket walks on normal blocks.
  - Added `TRACE_PROF_STAGING` + `struct staged_profs` (`dbt_trace_{commit,abort}_staged_locked`) so `!alone` batches eliminate the extra locked `dbt_sync_range` and sync staged trampolines alongside batch blocks in one unlocked `dbt_sync_all`.
  - Disarmed cold `prof_alloc_or_evict_slot` victims directly to `victim->orig_target`, avoiding a 16 MiB `d->table` lookup on eviction.
- **Capped translation-table pre-sizing & locked `dbt_disk.c` lookups (`engine.h`, `lib.rs`, `dbt.c`, `dbt_disk.c`, `dbt_cache.rs`)**: Added `appine_dbt_reserve_table` / `DbtSpace::reserve_table` and wired `DbtDiskCache::install_loaded` to reserve `(*entries / 4).min(196_608)` (up to `2^18` slots / 4 MiB, skipping 6 intermediate doublings without over-allocating 8 MiB tables in smaller `libxul.so` child processes) when `entries >= 16_384`. Switched `verify_guest` and `link_batch` to `dbt_table_find_locked`.

**Measured A/B on headless Firefox 160.0 (VM-local ext4 converged `.dbt` stores `295–297 MiB`, clean `--release --no-default-features` builds, baseline `abb750b8`/`1195f1fd` vs. Wave 5a):**
- **`WARM` startup (6x alternating A/B, converged stores, `entries/2` reserve)**: `ready` median **1,535.0 -> 1,486.1 ms (-48.9 ms / -3.2%)**, mean **1,539.6 -> 1,488.3 ms (-51.3 ms / -3.3%, 6/6 non-overlapping wins; 5/6 runs < 1.50 s, min 1,480.7 ms)**; `window` median **1,208.4 -> 1,154.4 ms (-54.0 ms / -4.5%)**, mean **1,208.8 -> 1,155.0 ms (-53.8 ms / -4.5%, 6/6 wins)**; `VmRSS` mean **995.9 -> 977.5 MiB (-18.4 MiB)**; `POST_TRIM` flat (**34.8 -> 34.7 MiB**); `flushes` dropped to `0` on runs staying under 128 MiB.
- **`WARM` startup (3x alternating A/B with final 4 MiB `TABLE_RESERVE_MAX_BLOCKS` cap)**: `ready` median **1,563.5 -> 1,520.9 ms (-42.6 ms, min 1,496.4 ms, 3/3 wins)**; `window` median **1,225.7 -> 1,181.3 ms (-44.4 ms, min 1,167.4 ms, 3/3 wins)**; `RssAnon` flat (**362.5–368.4 -> 361.4–370.9 MiB**); `VmRSS` mean **1,008.8 -> 982.3 MiB (-26.5 MiB)**; `POST_TRIM` **34.2–34.9 MiB**.
- **`COLD` startup (warm `.dbt`, 2x alternating A/B)**: `ready` mean **2,379.8 -> 2,341.2 ms (-38.6 ms)**; `window` mean **1,886.4 -> 1,859.7 ms (-26.7 ms)**.
- **`INTERACTIVE` (2x converged runs)**: `STARTUP` **window 1,150.7–1,151.5 ms / ready 1,474.8–1,477.0 ms**; `SMALL_ANIM` **59.5–59.7 fps** (`j33=1`); `FULL_ANIM` `run=1` **23.5–26.5 fps** (`max=73.1–450.7 ms`), `run=2` **26.3–26.4 fps** (`max=53.5–67.4 ms`); `SCROLL` **59.7 fps** (`p50=16.7–16.9 ms`, `j33=0`, `j50=0`, `max=24.8–28.7 ms`); `POST_TRIM` **47.1 MiB**.
- **Non-GUI & correctness verification**: `appine-bench` geomean **1.41x** (`sha256 1.07x`, `lz 1.89x`, `sort 1.50x`, `crc32 1.01x`, `vm 1.83x`, vs. 1.42x baseline); `appine-lockstep --iterations 200000` (Default & Go, 0 mismatches); `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings); macOS host `cargo check -p appine-engine`; `cargo test --workspace` (**67 suites, 1,381 passed, 0 failed**, including new `reserve_table_presizes_and_runs_blocks`, `mapped_trace_hints_filter_cold_loops_and_keep_hinted_traces`, and `multithreaded_staged_trampolines_and_no_prof_bloom`).

---

### 13. Wave 5b: Tier 1 In-Block Forward Branch / Guard Folding & Cross-Page Straight-Line Continuation

**Severity**: High (**72.3%** of `WARM_STARTUP` Parent main thread and **93.5%** of `FULL_ANIM` `Renderer` run inside Tier 1 translated code)
**Status**: Resolved (in-block forward conditional branch folding, `if/else` unconditional forward `B` diamond folding, dead-fallthrough `RET`/`B`/`BR` guard continuation, `g->known` join continuation, and cross-page straight-line block continuation with cross-page `dbt_nogroup_key`/`dbt_nogroup_bloom_add`/`dbt_ungroup` coverage)
**Modules**: `engine/dbt`, `engine/dbt-opt` (`core/engine/src/c/{dbt_internal.h,dbt.c,dbt_translate.c,dbt_group.c,dbt_cache.c,dbt_disk.c,dbt_loop.c,dbt_trace.c}`, `core/engine/tests/{dbt.rs,dbt/disk.rs}`)

**Instruction-level `perf` & `.dbt` Disassembly Findings (`4d14fc94`):**

Mapping post-flush `APPINE_PERF_MAP=1` + `perf record -e cpu-clock` samples onto disassembled `libxul.so.dbt` (`422,123` blocks, `127.39 MiB` host code, `5.52x` expansion over `25.9 MiB` guest code) isolated two structural Tier 1 codegen bottlenecks:
- **Massive overlapping tail-block duplication from unfolded forward branches**: Because Tier 1 translated every forward conditional branch (`B.cond`/`CBZ`/`CBNZ`/`TBZ`/`TBNZ`) as a side-exit stub (`R_CHAIN_FWD`), short `if (...) { ... }` skips, `if/else` diamonds, and early-return guards created **`84,044` overlapping duplicate tail blocks (`19.9%` of all `libxul.so` blocks, `36.18 MiB = 28.4%` of the 128 MiB code cache!)**. Dynamically, **`56.20%` of all `FULL_ANIM` `Renderer` samples** (`67.43%` in blocks with in-block forward cond branches) and **`33.88%` of `WARM_STARTUP` Parent `libxul.so` samples** executed inside overlapping duplicate blocks — e.g., SWGL's inner shader (`0x7fff9b5f52ac..5f0c`) spawned ~20 overlapping 256-instruction copies while `0x7fff9b4968e0` broke into 4 cascaded tails (`68e0 -> 6a50 -> 6ac4 -> 6b00`), breaking `dbt_groups[]`, re-checking `pending`/`dbt_fp_loaded`/`sp`, and thrashing L1i/iTLB.
- **Artificial 4 KiB page-boundary splits**: **`5,062` blocks** in `libxul.so` and **`12.47%` of post-folding `FULL_ANIM` `Renderer` samples** were split across 4 KiB code-page boundaries (`0x7fff9b5f4ee0 -> 5000` at `6.50%`, and tight 38-insn inner loop `0x7fff9b620fd8 -> 1000` at `5.97%`), doubling block transitions and splitting `dbt_groups[]` across page edges even though `dbt_cache.c` / `dbt_disk.c` already supported 2-page blocks for `fast_loop`.
- **Cold guard continuations past `RET`/`B`/`BR`**: Even after folding forward conditional and `if/else` `B` branches, **`40,193` blocks (`10.0%` of `libxul.so`)** still had a forward conditional branch jumping directly past an early-return `RET` (`22,811`) or cold-exit `B` (`17,382`) into the hot continuation at `end_pc`.

**Resolution:**
- **In-block forward conditional & `if/else` unconditional `B` folding (`dbt_internal.h`, `dbt.c`, `dbt_translate.c`, `dbt_group.c`, `dbt_trace.c`)**:
  - `scan_block()` scans up to `MAX_BLOCK_INSNS` (256) and identifies up to `MAX_FWD_BRANCHES = 32` strictly-forward in-block conditional branches (`B.cond`/`CBZ`/`CBNZ`/`TBZ`/`TBNZ`) and `if/else` unconditional forward `B` (when `s + 1` is targeted by an earlier folded branch) across up to `MAX_FWD_JOINS = 32` join targets, precomputing exact forward-DAG dominance upper bounds `dom_end[L] = min({block_len} U {T : br < L < T})`.
  - Forward branches emit local placeholder branches (`fwd_fixups`, reserving `x->fwd_pending` budget slots and falling back cleanly to `R_CHAIN_FWD` stubs — including `FIX_IMM26` for unfolded `B` — if `budget_full` or `fallback` stops the block early); join points patch local branches via `patch_local()`, perform an exact `sp_aligned` meet across incoming edges (ignoring dead fallthrough after `B`), and reset `konst`, `affine_valid`, `t2_group`, and `tmp_guest`.
  - `dbt_plan_group()` caps lookahead at `dom_end[x->idx]` so groups started inside a skipped arm never leak past a join point, while dominating groups started before a branch span right across `if` and `if/else` diamonds: `M_REG` and affine groups intersect incoming edge states at live joins (restoring saved branch state after dead fallthrough) and force `T2` reload (`clobbered = true`); `g->known` constant groups clear `konst` and force reload at joins so post-join `ADRP+LDR` loads to the same constant page still coalesce.
  - `trace_compile()` clears `x->has_fwd` so trace compilation remains unaffected.
- **Dead-fallthrough terminator continuation (`dbt_internal.h`, `dbt.c`, `dbt_group.c`)**: When a non-fallthrough terminator (`RET`, `BR`, or non-folded `B`) is followed by an `s + 1` already targeted by an earlier folded forward branch, `scan_block()` marks `is_dead_term[s]` and continues translating into `s + 1` using the exact same dead-fallthrough join-meet (`prev_dead` in `dbt.c`, `cdead`/`mdead`/`adead` in `dbt_group.c`), collapsing early-return and cold-exit guards into single blocks.
- **Cross-page straight-line block continuation (`dbt_internal.h`, `dbt.c`, `dbt_loop.c`, `dbt_cache.c`, `dbt_disk.c`)**: Added lazy `dbt_extend_page1(x)` (unified with `dbt_loop.c::fetch_guest_fast`) allowing straight-line blocks to continue across at most one 4 KiB page boundary when page 1 is mapped `PROT_EXEC`, matches `d->shared` domain, and is not a registered libc memop entry. Lifted `dbt_disk.c::valid_entry`'s `fast_loop`-only cross-page check (bounded by `MAX_BLOCK_INSNS` and `contains(s, pc, nguest)`), extended `dbt_ungroup()` to scan `page - 1` when `cross_page_blocks > 0`, and widened `dbt_nogroup_bloom_add()` + `dbt_nogroup_key()` to cover `[pc, pc + 4 * MAX_BLOCK_INSNS)` across page boundaries.

**Codegen impact on `libxul.so.dbt` hotspots:**
- `0x7fff9b5f5168..5d6c` (top SWGL shader): ~20 overlapping 256-insn duplicate blocks collapsed into 4 clean non-overlapping blocks running at **1.26–1.38 host words/guest insn** (**93–97% grouped**).
- `0x7fff9b4968e0` (`14.56%` SWGL texture gather): `nh 472 -> 422`, with cascading tail blocks `6a50`, `6ac4`, and `6b00` (`4.83%`) completely eliminated.
- `0x7fff9b5f4ee0` + `5000` (`6.50%`): merged across page boundary into 1 block (`ng=134`, `nh 284 -> 240`, `47/51 = 92.2%` grouped).
- `0x7fff9b620fd8` + `1000` (`5.97%` inner loop): merged across page boundary into 1 block (`ng=38`, `nh 137 -> 103`, `13/15 = 86.7%` grouped).

**Measured A/B on headless Firefox 160.0 (VM-local ext4 converged `.dbt` stores, clean `--release --no-default-features` builds, untouched `4d14fc94` baseline vs. Wave 5b):**

| Metric | Baseline `4d14fc94` | Wave 5b | Delta |
|---|---:|---:|---:|
| **`WARM` `window`** (5x A/B; settled runs 2–5 med) | `1205.8 ms` (`1202.2 ms`) | **`1150.0 ms`** (**`1146.2 ms`**) | **`-55.8 ms (-4.6%)`** (5/5 wins) |
| **`WARM` `ready`** (5x A/B; settled runs 2–5 med) | `1510.7 ms` (`1507.5 ms`) | **`1440.7 ms`** (**`1439.3 ms`**) | **`-70.0 ms (-4.6%)`** / settled **`-68.2 ms (-4.5%)`** (5/5 wins) |
| **`WARM` `flushes`** (5 runs) | `4 / 5` flushed | **`0 / 5` flushed** | **Eliminated** |
| **`WARM` `VmRSS` / `RssShmem`** (settled med) | `968.2 / 291.0 MiB` | **`938.4 / 266.0 MiB`** | **`-29.8 / -25.0 MiB`** |
| **`WARM` `blocks` / `exits_chain`** | `471k–482k` / `234k–239k` | **`420k–431k`** / **`183k–190k`** | **`-9.9%`** / **`-20.3%`** |
| **`INTERACTIVE` `ready`** (3x A/B med) | `1474.8 ms` (`window 1173.9 ms`) | **`1418.3 ms`** (`window 1132.2 ms`) | **`-56.5 ms (-3.8%)`** (3/3 wins) |
| **`FULL_ANIM` run 1** (3x A/B med) | `22.2 fps`, `p50 38.1 ms`, `j50=11` | **`24.6 fps`**, **`p50 34.5 ms`**, **`j50=9`** | **`+2.4 fps (+10.8%)`**, **`-3.6 ms (-9.4%)`** (3/3 wins; earlier 3x A/B `22.5 -> 25.7 fps`, `+14.2%`) |
| **`FULL_ANIM` run 2** (3x A/B med) | `24.2 fps`, `p50 38.8 ms`, `j50=19` | **`27.0 fps`**, **`p50 34.2 ms`**, **`j50=10`** | **`+2.8 fps (+11.6%)`**, **`-4.6 ms (-11.9%)`**, **`j50 -47%`** (3/3 wins; earlier 3x A/B `24.7 -> 27.9 fps`, `+13.0%`) |
| **`SMALL_ANIM` / `SCROLL`** (3x A/B med) | `59.1` / `59.7 fps` | **`59.3`** / **`59.7 fps`** (`j33=0`) | **Parity (60 fps)** |
| **`INTERACTIVE` `blocks` / `exits_chain`** | `902k–920k` / `496k–506k` | **`828k–832k`** / **`414k–416k`** | **`-9.6%`** / **`-17.7%`** |
| **`libxul.so.dbt` size** | `201 MiB` | **`194 MiB`** | **`-7 MiB`** |

- **Non-GUI & correctness verification**: `appine-bench` geomean **1.41x** (`sha256 1.06x`, `lz 1.90x`, `sort 1.50x`, `crc32 1.02x`, `vm 1.82x`, parity with `4d14fc94`'s `1.41x`); `appine-lockstep --iterations 200000` (Default & Go, 0 mismatches); `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings); macOS host `cargo check -p appine-engine`; `cargo test --workspace` (0 failures, including 3 new regression tests in `core/engine/tests/dbt.rs`: `forward_cond_folding_groups_and_join_meets`, `forward_ifelse_b_and_dead_terminator_continuation`, and `cross_page_straight_line_block_grouping_invalidation_and_ungroup`).

---

### Post-Wave 5b Unbiased Startup & Interactive Profile (`828bfe94`)

After Wave 5a (#12) and Wave 5b (#13) landed in `828bfe94`, we rebuilt the headless benchmark harness with frame pointers and debuginfo (`--release`, `--no-default-features`, `-C force-frame-pointers=yes -C debuginfo=2`, `-fno-omit-frame-pointer -g`), converged a fresh VM-local ext4 store copy (`/ltp/ff-prof-w5b-prof/store`, `dbt-cache` `254 MiB`, `libxul.so.dbt` `179 MiB`) for `828bfe94`'s engine fingerprint, and captured scoped `perf record -F 999 -e cpu-clock -g --call-graph fp` profiles across `WARM_STARTUP` (two independent unbiased `warm_nomap` runs without `APPINE_PERF_MAP=1`, `window = 1,137.6–1,150.1 ms`, `ready = 1,426.1–1,436.8 ms`, matching no-`perf` `1,421.7–1,433.9 ms`) and `FULL_ANIM` (`full1_nomap` unbiased steady run at `26.2 fps`, `4,136` samples, plus `full2_map` with `APPINE_PERF_MAP=1`, `4,094` samples, which caught the ~400 ms interactive stall live).

**Unbiased Parent main-thread (`guest-2`) 100% CPU budget (`1195f1fd` Post-Wave 4 vs. `828bfe94` Post-Wave 5b, no `APPINE_PERF_MAP=1`, 2-run mean):**

| Bucket | Post-Wave 4 (`1195f1fd`) | Post-Wave 5b (`828bfe94`, 2-run mean) | Delta | Share at `828bfe94` |
|---|---:|---:|---:|---:|
| **Translated guest code + `dbt_shared_routines`** (incl. JIT/runtime page faults) | 1,049 ms (976 user + 73 faults) | **870 ms** (833 user + 37 faults; runs 877 / 863) | **-179 ms (-17.1%)** | **72.3%** |
| **DBT template materialization, link, icache sync & `dbt_run` dispatch** | 253 ms (206 stage/link/sync + 47 `dbt_run`) | **217 ms** (206 stage/link/sync + 11 `dbt_run`; runs 213 / 220) | **-36 ms (-14.2%)** | **18.0%** |
| **DBT live translation** (`dbt_translate_insn`, `dbt_plan_group`, `scan_block`, etc.) | 36 ms | **23 ms** (runs 23 / 23) | **-13 ms (-36.1%)** | **1.9%** |
| **`task::load_disk`** (`<= 16 MiB` sync prewarm; `libxul.so` is 0 ms async) | 29 ms | **31 ms** (runs 29 / 33) | +2 ms | **2.6%** |
| **`Mm::sync_except`** (`record_disk_sources` + `CodeGroup`) | 13 ms | **9 ms** (runs 7 / 10) | -4 ms | **0.7%** |
| **All other Appine kernel syscalls & runtime** | 70 ms | **55 ms** (runs 49 / 61) | -15 ms | **4.6%** |
| **Parent main-thread total CPU** | **1,450 ms** | **1,204 ms** (runs 1,198 / 1,210) | **-246 ms (-17.0%)** | **100%** |
| **Parent off-CPU wall gap** (`wall - main CPU`) | 241 ms (1,691 ms wall) | **227 ms** (**1,431 ms** wall; runs 239 / 216) | -14 ms | **15.9% of wall** |

**Key findings from the Post-Wave 5b unbiased profile:**

1. **Wave 5b delivered a -179 ms (-17.1%) drop in translated guest execution and Wave 5a eliminated trampoline/table overhead**: On matched frame-pointer builds, Parent main-thread CPU dropped **-246 ms (-17.0%)** (`1,450 -> 1,204 ms`; `-790 ms / -39.6%` vs. Post-Wave 3's `1,994 ms`). `dbt_trace_trampoline_locked` + `prof_alloc_or_evict_slot` dropped from **15 ms -> 0 ms**, `table_rebuild` dropped from **13 ms -> 2–5 ms**, `dbt_run` self dropped from **33–47 ms -> 7–15 ms**, and background `appine-dbt-load` CPU dropped from **96 ms -> 34–38 ms** (`t = 55..100 ms`, 100% off the critical path).
2. **Remaining non-guest DBT startup runtime is ~217 ms (18.0%), dominated by `install_mapped_direct` (`141–146 ms` inc)**:
   - `sync_written` / `dbt_sync_all`: **50–61 ms** (`35–41 ms` user `ic ivau` + `14–19 ms` kernel `__pi_caches_clean_inval_pou`).
   - `stage_mapped_from_image` (`dbt_mapped_stage_locked`): **48–55 ms** (`21–25 ms` `libc` `memcpy` + `19–23 ms` self + `10–11 ms` W^X writable-alias page faults).
   - `dbt_link_block` + `dbt_link_block_raw`: **32–37 ms**.
   - `install_mapped_direct` self + lock + `dbt_table_insert` + non-stage faults: **~25–30 ms**.
   - `prepare_block` / `template_fetch` (non-immutable / anonymous): **13–16 ms**; `exec_memop` / `appine_interp_step`: **10–12 ms**; `dbt_run` dispatch self: **7–15 ms**.
3. **Parent's ~227 ms off-CPU gap (15.9% of wall) reproduces the same three child/renderer stalls across both runs**: `forkserver` (`guest-92`, `[452..476 ms]`, 25–37 ms), `glycin-svg` + `bwrap` (`guest-110`, `[490..521 ms]`, 28–30 ms), and initial WebRender frame composition on `Renderer` / `WRRenderBackend#0` / `SwComposite` / `WRSceneBuilder#0` (`[1,110..1,136 ms]`, 24 ms).
4. **Root cause of the ~400–450 ms `FULL_ANIM` interactive stall caught red-handed (`#14`, `dbt_flushed_invalidate_range_locked` O(N) linear scan under `d->lock`)**:
   - In `full2_map.data` (`max = 411.8 ms`, identical `395.5–418.9 ms` spikes observed across both `FULL_ANIM_1` and `FULL_ANIM_2` unbiased runs), `Renderer` (`guest-67`, normally `199–200` samples per `200 ms` bucket) dropped to **`11` samples (`0` JIT)** during `[600..800 ms]` and `91` samples (`40` JIT) during `[800..1000 ms]`, with four consecutive off-CPU stalls (`79.8 + 67.9 + 29.6 + 28.2 = 205.5 ms` in `[587..800 ms]` alone).
   - Throughout the entire stall, `guest-2` (Parent main thread), `guest-50`, `guest-9`, and `guest-233` (`SwComposite`) burned **>200 ms CPU inside `dbt_flushed_invalidate_range_locked()` (`core/engine/src/c/dbt_disk.c:331-349`)** holding `d->lock`! Even in the stall-free unbiased `full1_nomap.data` (`26.2 fps`, `max = 83.1 ms`), `dbt_flushed_invalidate_range_locked` was the **#1 non-JIT symbol on `Renderer` (`25` samples = `0.75%`)**.
   - **Mechanism**: Once Parent crosses 128 MiB during post-load settle and runs one capacity flush (Wave 4 #9), `d->flushed_items` retains ~400,000 tag-0 shared blocks. Every subsequent `dbt_invalidate_locked()` (e.g., SpiderMonkey JIT `ic ivau` / W^X `mprotect` bursts on `[anon:js-executable-memory]`, which is *private anonymous* memory not even in `d->flushed_items`) linearly scans all ~400,000 entries under `d->lock`, freezing every thread in Firefox Parent for ~400 ms.
5. **`FULL_ANIM` `Renderer` hotspots are now heavily concentrated (no longer flat)**:
   - Unbiased `full1_nomap`: `Renderer` (`guest-67`) accounts for **80.4%** of phase CPU (`3,327 / 4,136` samples), executing **98.2% in JIT** (`0.9%` DBT runtime — almost all `dbt_flushed_invalidate_range_locked` — `0.6%` host kernel, `0.2%` Appine kernel).
   - Mapped `full2_map` (`3,065` JIT samples across `299` unique blocks): after Wave 5b eliminated duplicate tails and cross-page splits, concentration jumped from Wave 3's `Top 10 = 30.9% / Top 20 = 41.3% / Top 50 = 62.9%` to **`Top 10 = 47.8% / Top 20 = 65.3% / Top 50 = 82.3%`**, with just the **top 5 `libxul.so` blocks accounting for 30.5%** of `Renderer` (`g_7fff95c0bdb4` 8.30% [1,256 B], `g_7fff97680a30` 6.36% [300 B], `g_7fff96b1be34` 5.72% [928 B], `g_7fff96b1bcd4` 5.24% [972 B], `g_7fff96159328` 4.86% [252 B]; plus `g_7fff9cd53724` 3.31% at just `112 B`). Unlike pre-Wave 5b, targeted inspection of these top ~10–15 SWGL blocks is now high-leverage.

---

### 14. Engine / DBT Cache: `dbt_flushed_invalidate_range_locked` O(N) Linear Scan Causes ~400 ms Interactive Stalls

**Severity**: High (reproducible ~400 ms `FULL_ANIM` / interactive UI freeze across all threads in any process after a capacity flush when JIT/W^X invalidations fire)
**Status**: Resolved (exact per-page hash buckets `flushed_page_head`/`flushed_page_next`, 32 KiB 2-hash `flushed_page_bloom`, `[flushed_min_page, flushed_max_page]`, `flushed_has_cross_page`, and immutable `flushed_shared` range-overlap filtering)
**Modules**: `engine/dbt` (`core/engine/src/c/{dbt_internal.h,dbt.c,dbt_disk.c}`, `core/engine/tests/dbt/disk.rs`)

- **Root cause**: `dbt_flushed_invalidate_range_locked(d, first_page, last_page)` (`core/engine/src/c/dbt_disk.c:331-349`) ran on every `dbt_invalidate_locked()` whenever `d->flushed_live > 0`, linearly scanning all `d->flushed_count` (~400,000) tag-0 entries under `d->lock` even when `[first_page, last_page]` targeted anonymous private JIT memory (`[anon:js-executable-memory]`) that had zero overlap with `d->flushed_items`.
- **Resolution**:
  - **Lazy page index + 32 KiB 2-hash Bloom filter (`dbt_internal.h`, `dbt_disk.c`)**: Alongside `flushed_items` and `flushed_slots`, `dbt_flushed_save_locked` lazily `dbt_zalloc`s `flushed_page_head` (`1 << PAGE_BUCKET_BITS` = 64 KiB), `flushed_page_next` (`KEEP_MAX_BLOCKS` 1-based next links, never unlinked so block revivals keep their bucket membership), and `flushed_page_bloom` (`FLUSHED_BLOOM_SHIFT = 18`, 262,144 bits = 32 KiB, ~1.2% FPR at 15k distinct pages), while tracking `flushed_min_page`, `flushed_max_page`, and `flushed_has_cross_page` (updated on both fresh inserts and `*slot` revivals when `nguest` grows across a 4 KiB page boundary; `_Static_assert`-verified `4 * MAX_BLOCK_INSNS <= APPINE_PAGE_SIZE`). All five allocations are freed in `dbt_flushed_free_locked`.
  - **`flushed_shared` O(log N) disjoint skip (`dbt_internal.h`, `dbt.c`, `dbt_disk.c`)**: Added `shared_ranges_overlaps_pages` (and filtered zero-length/wrapping ranges in `build_shared_ranges`, clearing `d->flushed_shared = NULL` in `drop_shared`). `dbt_flushed_save_locked` binds `d->flushed_shared = d->shared` when every saved entry lies inside `d->shared` (falling back to `NULL` conservatively if any entry falls outside or `d->shared` changed before a second flush), and `dbt_flushed_retire_outside_locked` rebinds `d->flushed_shared = ranges` on `appine_dbt_unshare`.
  - **O(1) / O(page) invalidation & `has_source_blocks` (`dbt_disk.c`)**: `dbt_flushed_invalidate_range_locked` exits in O(1) on empty/`[flushed_min_page, flushed_max_page]` miss or O(log N) on `flushed_shared` miss (covering both small and `>= INVALIDATE_MAX_PAGES` disjoint JIT ranges); for small/medium ranges (`< INVALIDATE_MAX_PAGES`) it checks `first_page - 1` (when `flushed_has_cross_page`) and `[first_page, last_page]` through `flushed_bloom_hit` + `flushed_page_head` buckets, falling back to a linear scan only for overlapping `>= INVALIDATE_MAX_PAGES` ranges. `appine_dbt_source_has_blocks` reuses the same range/shared/Bloom/bucket index for `<= 256`-page sources.
- **Measured A/B on headless Firefox 160.0 (VM-local ext4 converged `.dbt` stores, clean `--release --no-default-features` builds, untouched `828bfe94` baseline vs. `#14`, every run hitting `flushes = 1`):**
  - **`FULL_ONLY` (4x alternating A/B)**:
    - Baseline `828bfe94`: `FULL_ANIM_1` `26.0–26.6 fps` (`max 78.6–88.8 ms`, `p99 58.8–71.2 ms`), `FULL_ANIM_2` **`24.0–24.8 fps` (`max 392.3–415.6 ms`, 4/4 runs froze ~400 ms)**.
    - Post-`#14`: `FULL_ANIM_1` **`26.4–27.5 fps` (`max 54.8–59.3 ms`, `p99 53.0–55.5 ms`)**, `FULL_ANIM_2` **`26.9–27.3 fps` (+2.7 fps / +11%, `max 53.4–57.7 ms`, -339 to -362 ms / -86%, 0/4 stalls)**.
  - **`INTERACTIVE` (2x alternating A/B)**:
    - Baseline `828bfe94`: `SMALL_ANIM` `59.7–59.9 fps` (`max 38.3–45.5 ms`, `j33=1`), `FULL_ANIM_1` **`24.2–25.1 fps` (`max 412.4–425.0 ms`, 2/2 runs froze >410 ms)**, `FULL_ANIM_2` `26.5–27.1 fps` (`max 69.6–82.0 ms`), `SCROLL` `59.0–60.1 fps` (`max 26.6–36.2 ms`, `j33=0–3`).
    - Post-`#14`: `SMALL_ANIM` **`60.1–60.2 fps` (`max 23.0–24.2 ms`, `j33=0`)**, `FULL_ANIM_1` **`27.1–27.8 fps` (`max 54.5–54.8 ms`, -358 to -370 ms / -87%, 0/2 stalls)**, `FULL_ANIM_2` **`26.7–27.1 fps` (`max 56.2–67.4 ms`)**, `SCROLL` **`60.0–60.1 fps` (`max 23.7–24.1 ms`, `j33=0`, `j50=0`)**.
  - **Unbiased `perf` (`appine-perf`, `-F 999 -e cpu-clock -g --call-graph fp`, no `APPINE_PERF_MAP`, `4,290` samples each)**: `dbt_flushed_invalidate_range_locked` dropped from **`78` samples (`1.89%`) in `FULL_ANIM_1` and `384` samples (`9.38%`) in `FULL_ANIM_2` (`828bfe94`)** to **`0` samples (`0.00%`)** in both `FULL_ANIM_1` (`max = 56.1 ms`) and `FULL_ANIM_2` (`max = 67.1 ms`); no non-JIT symbol in `ff-bench-prof` exceeded `0.35%`.
  - **Non-GUI & correctness verification**: `appine-bench` geomean **1.41x** (`sha256 1.06x`, `lz 1.89x`, `sort 1.50x`, `crc32 1.02x`, `vm 1.83x`), `appine-lockstep --iterations 200000` (Default & Go, 0 mismatches), `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings), macOS host `cargo check -p appine-engine`, `cargo test --workspace` (**68 suites, 1,386 passed, 0 failed**, including new `disk::flushed_page_index_invalidation_cross_page_revival_and_shared_filters`).

---

### 15. Wave 7 (7a + 7b + 7c): General Tier 1 Codegen — Group-Base Caching, Fast-Loop Promotion, and Immutable `.rodata` Constant Folding

**Severity**: High (after Wave 6 eliminated the ~400 ms stall, `FULL_ANIM` `Renderer` executed **96.8–98.6%** inside Tier 1 JIT at **28.2 fps** vs. **33.9 fps** native SWGL)
**Status**: Resolved (Wave 7a: `GROUP_MAX = 128`, 3-register `{T2,T1,T0}` group-base cache with join preservation, `g->anchor` centering; Wave 7b: unshifted `[R_add, Rn]` fast-loop root, rotated pointer induction, tail-duplicated conditional early back-edge, `FAST_LOOP_MAX_SIDE_EXITS = 8`; Wave 7c: immutable ELF `.rodata` constant folding with deduplicated trailing literal pools, `force_nwatch` guard, `HEADER_FLAG_RO_*` `.dbt` persistence, eager `> EAGER_MAX` superpage prefill, and surgical revocation)
**Modules**: `engine/dbt`, `engine/dbt-opt`, `kernel/mmu` (`core/engine/include/appine/engine.h`, `core/engine/src/lib.rs`, `core/engine/src/c/{emit.h,dbt_internal.h,dbt_group.c,dbt_translate.c,dbt_loop.c,dbt_trace.c,dbt.c,dbt_cache.c,dbt_disk.c}`, `core/kernel/src/mm.rs`, `core/engine/tests/{dbt.rs,dbt_loop.rs,dbt_trace.rs,dbt/disk.rs}`)

**Post-Wave-6 instruction-level hotspot re-attribution (`8de989ff`):**
Discarding pre-flush `perf.map` entries after Parent's single settle-window capacity flush corrected the `full2_map` attribution from §Post-Wave 5b: `guest-67` (`Renderer`, `3,045` JIT samples across `203` unique blocks) was actually led by **`#1 g_7fff9b4968e0` (`18.56%`, `ng=196, nh=421, 2.15x`)**, `#2 g_7fff9b5f5168` (`7.62%`, `nh=354`), `#3 g_7fff9b5f5968` (`7.26%`, `nh=329`), `#4 g_7fff9b5f4ee0` (`7.16%`, `nh=240`), `#5 g_7fff9b620fd8` (`5.71%`, `ng=38, nh=103`, unpromoted inner loop), and `#6 g_7fff9b5f5568` (`5.29%`, `nh=323`). Instruction-level classification of all `3,045` JIT samples isolated three general Tier 1 codegen opportunities:
1. **`dbt_groups[]` spill/reload thrash (`4.81%` of JIT) & `GROUP_MAX = 32` cap**: Large interleaved shader blocks (`#2/#3/#4/#6`, `51–60` memory ops across 2–3 concurrent groups) spilled and reloaded `T2` via `cpu->dbt_groups[]` on every interleaving switch and prematurely split `> 32`-member groups.
2. **Unpromoted SWGL inner loop `#5 g_7fff9b620fd8` (`5.71%` of JIT)**: A 38-instruction cross-page inner loop combining rotated pointer induction (`mov x8, x10; add x10, x8, #4`), unshifted `[R_add, Rn]` addressing, a tail-duplicated conditional self-back-edge before `B head`, and >4 side exits fell just outside `dbt_loop.c`'s matcher.
3. **Immutable `.rodata` `ADRP + LDR` TLB checks (`#1`, `#3`, `#9`, `#12` and thousands of `libxul.so` blocks)**: Loads from read-only ELF `.rodata` (SIMD shuffle/blend constants, scalar tables) emitted full `known_const` soft-TLB probes + refill stubs + register pressure instead of folding the immutable constant into a single PC-relative literal load or `MOVZ`/`MOVN`.

**Resolution:**
- **Wave 7a — Grouping & 3-register group-base cache (`dbt_internal.h`, `dbt_group.c`, `dbt_translate.c`, `dbt.c`, `dbt_trace.c`)**:
  - Raised `GROUP_MAX` `32 -> 128` and centered `g->anchor` so host offsets fit signed/unsigned scaled immediates without extra address arithmetic.
  - Replaced single-register `t2_group` with a 3-register `{T2, T1, T0}` group-base cache (`grp_reg[3]`, `dbt_grp_reset`, join-point intersection preserving live `{T2, T1, T0}` group bases across folded forward branches), avoiding `dbt_groups[]` reloads whenever up to 3 groups interleave.
- **Wave 7b — Fast-loop matcher expansion (`dbt_loop.c`)**:
  - Added `fast_ptr::unshifted` (keeping `Rn` as guest VA and addressing via `[add_host, Rn]`) with rotated pointer induction (`rot_reg`/`rot_off`, prologue `A == R + rot_off` check), folded tail-duplicated conditional self-back-edges targeting `x->pc` before an unconditional `B x->pc` latch (`fl_tail_uncond_back`), and raised `FAST_LOOP_MAX_SIDE_EXITS` `4 -> 8`.
- **Wave 7c — Immutable ELF `.rodata` constant folding (`engine.h`, `lib.rs`, `emit.h`, `dbt_internal.h`, `dbt_translate.c`, `dbt.c`, `dbt_cache.c`, `dbt_disk.c`, `dbt_trace.c`, `mm.rs`)**:
  - Added `DbtSpace::set_ro_sources` (`RO_SOURCES = IMMUTABLE_MAX_SOURCES = 512`), `try_fold_rodata` in `emit_memop` (folding ungrouped `LDR S/D/Q/W/X/SW` via PC-relative `enc_ldr_lit` against up to `MAX_RO_LITS = 16` deduplicated trailing literal-pool entries in `dbt_emit_stubs`, and `LDRB/H/SB/SH` via `emit_mov_const`, retrying `prepare_block` once with `force_nwatch = true` at `code[ENTRY_CHECK_WORDS]`), and `trace_compile` `ro_*` field resets + `dbt_emit_stubs` literal-count reset.
  - Persisted same-file `.rodata`-folded blocks in `"APPDBTC1"` `.dbt` images via `HEADER_FLAG_RO_SELF` (bit 31, Layout B single `R E` segment), 8-bit ELF segment gap pages (`bits 30:23`, e.g. `libxul.so`'s 16-page `p_vaddr - p_offset` gap), 23-bit `req_pages`, and `RECORD_FLAG_RO_FOLDED`, validated via `ro_immutable_satisfies_mode` across `template_fetch`, `install_mapped_direct`, and `prewarm_checked`.
  - Wired `Mm::sync_ro_sources` (`core/kernel/src/mm.rs`) filtering immutable read-only `PrivateFile` VMAs to inodes holding an `EXEC` `PrivateFile` VMA, reconciling `CodeGroup::{ro_ranges, ro_demoted}`, eagerly prefilling `> EAGER_MAX` (1 MiB) ELF `.rodata` VMAs via `prefill_ro_sources` (2 MiB superpages via `fill_shared` up to `v.eager_len()`, doubling `libxul.so` cold-start folding from `3,134` to `7,104` blocks), and surgically retiring only dropped libraries' `b->ro_folded` blocks in `retire_dropped_ro_locked` (`0` full flushes on `CodeGroup` `.rodata` demotions).

**Measured alternating A/B on headless Firefox 160.0 (VM-local ext4 converged `.dbt` stores, clean `--release --no-default-features` builds, frozen Wave 6 `8de989ff` baseline vs. Wave 7a+7b+7c):**

| Metric | Frozen Wave 6 `8de989ff` | Wave 7 (7a+7b+7c) | Delta |
|---|---:|---:|---|
| **`FULL_ANIM` (`full_only`, 4x A/B = 8 windows)** | mean `28.16 fps` (med `28.20`, `27.9–28.4`), `p50 34.39 ms` | mean **`28.94 fps`** (med **`28.95`**, **`28.5–29.5`**), `p50 33.94 ms` | **`+0.78 fps (+2.8%)`**, **8/8 wins** |
| **`FULL_ANIM` (`interactive`, 2x A/B = 4 windows)** | mean `28.30 fps` (med `28.25`, `28.1–28.6`), `p50 33.98 ms` | mean **`29.20 fps`** (med **`29.20`**, **`29.1–29.3`**), `p50 33.68 ms` | **`+0.90 fps (+3.2%)`**, **4/4 wins** |
| **`FULL_ANIM` (all 12 windows combined)** | mean `28.21 fps` (med `28.20`), `p50 34.25 ms`, `j50 6.75` | mean **`29.02 fps`** (med **`29.20`**, peak **`29.5`**), `p50 33.85 ms`, `j50 5.50` | **`+0.82 fps (+2.9%)`**, **med `+1.00 fps`**, **12/12 wins** (~85.6% native SWGL) |
| **`WARM` `window` / `ready` (4x A/B mean)** | `1,152.1 ms` / `1,437.5 ms` (`0/4` flushes) | **`1,147.0 ms`** / **`1,435.4 ms`** (`0/4` flushes) | **`-5.1 ms` / `-2.1 ms`** (zero regression; all-10-run `ready` `1,447.3 -> 1,443.6 ms`) |
| **`SMALL_ANIM` / `SCROLL` (2x A/B mean)** | `59.9` / `59.65 fps` (`j33=0` / `0–1`) | **`59.8`** / **`59.35 fps`** (`j33=0` / `1`) | **Parity (60 fps)** |
| **`.dbt` disk cache size (`dbt-cache/`)** | `272 MiB` | **`253 MiB`** (`9,882` `ro_folded` across 36 libs; `7,104` in `libxul.so`) | **`-19 MiB (-7.0%)`** |
| **Live `VmRSS` / `POST_TRIM` (`warm`)** | `~944 MiB` / `36.0–39.5 MiB` | **`~944 MiB`** / **`38.4–40.2 MiB`** | Neutral live RSS (`+2–3 MiB` trimmed from 72 B templates) |

*(Incremental milestones against frozen `8de989ff`: Wave 7a alone lifted `FULL_ANIM` `28.05 -> 28.80 fps` [+0.75 fps, 6/6 wins]; Wave 7a+7b hit `28.17 -> 28.92 fps` [peak `29.2`]; Wave 7a+7b+7c reached `28.21 -> 29.02 fps` [median `29.20`, peak `29.5`].)*

**Post-Wave-7 `perf` profile (`full_only`, `APPINE_PERF_MAP=1`, `guest-67` `Renderer` = `7,086` samples, `98.6%` JIT):**
- **Wave 7a verified**: `dbt_groups[]` spill/reload dropped from **`4.81% -> 0.70%`** (**-85%**); `#2 g_7fff9b5f5168` `nh 354 -> 327` (`1.28x`), `#4 g_7fff9b5f5968` `nh 329 -> 300` (`1.17x`), `#6 g_7fff9b5f5568` `nh 323 -> 295` (`1.15x`).
- **Wave 7b verified**: `#5 g_7fff9b620fd8` (`6.01%` JIT) promoted to `fast_loop` (`fl=1`) and runs 100% in its native loop body; `#8 g_7fff9b4916a4` (`3.76%` JIT) also runs `fl=1`.
- **Wave 7c verified**: 4 of the Top 15 SWGL blocks fold `.rodata` (`#1 g_7fff9b4968e0` `nh 421 -> 412`, `#3 g_7fff9b5f4ee0` `nh 240 -> 223`, `#9 g_7fff9b6a0ae4`, `#12 g_7fff9b6a2174`), with `tlb_ldp` at just `0.60%` and `rodata_ldr_literal` at `0.29%`.
- **Non-GUI & correctness verification**: `appine-bench` geomean **1.41x** (`sha256 1.07x`, `lz 1.88x`, `sort 1.50x`, `crc32 1.01x`, `vm 1.83x`, parity with baseline `1.41x`); `appine-lockstep --iterations 200000` (Default & Go, 0 mismatches); `cargo clippy --workspace --all-targets -- -D warnings` (0 warnings); macOS host `cargo check -p appine-engine`; `cargo test --workspace` (**67 suites, 1,390 passed, 0 failed**, excluding only the pre-existing Tier 0 `/work` virtiofs `store_relatime` drift flake; includes new Wave 7a/7b/7c engine, disk, trace, and kernel MMU tests).

---

### Post-Wave 7 Unbiased Startup & Instruction-Level `FULL_ANIM` Profile (`80b4f0bd`)

After Wave 7 landed in `80b4f0bd`, we rebuilt `ff-bench-prof` with frame pointers and debuginfo (`--release`, `--no-default-features`, `-C force-frame-pointers=yes -C debuginfo=2`, `-fno-omit-frame-pointer -g`), converged the VM-local ext4 `.dbt` store (`/ltp/ff-prof-w7c/store`, `dbt-cache` `261 MiB`, `libxul.so.dbt` `191.6 MiB` / `381,463` entries) to `80b4f0bd`'s engine fingerprint, and captured 5 scoped `perf record -F 999 -e cpu-clock -g --call-graph fp` profiles: two unbiased `WARM_STARTUP` runs without `APPINE_PERF_MAP` (`warm_nomap`: `window 1,150.1 ms / ready 1,438.9 ms`; `warm_nomap2`: `window 1,158.8 ms / ready 1,449.5 ms`), one unbiased `FULL_ANIM` capture (`full1_nomap`: `FULL_ANIM_1 28.1 fps / max 55.2 ms`, `FULL_ANIM_2 29.1 fps / max 55.7 ms`), and mapped `full2_map` (`29.1 / 28.2 fps`, `max 52.7–57.8 ms`) + `warm_map` captures with `APPINE_PERF_MAP=1`.

**Unbiased Parent main-thread 100% CPU budget (`828bfe94` Post-Wave 5b vs. `80b4f0bd` Post-Wave 7, no `APPINE_PERF_MAP`, 2-run mean):**

| Bucket | Post-Wave 5b (`828bfe94`, 2-run mean) | Post-Wave 7 (`80b4f0bd`, 2-run mean) | Share at `80b4f0bd` | Breakdown / Notes |
|---|---:|---:|---:|---|
| **Translated guest code + faults** (incl. JIT/runtime kernel) | 870 ms (72.3%) | **861 ms** (runs 862 / 859) | **71.8%** | `801–817` JIT user + `22–25` JIT faults + `23–33` other host kernel; flat across cold startup blocks |
| **DBT materialization, link, icache sync & `dbt_run` dispatch** | 217 ms (18.0%) | **217 ms** (runs 223 / 211) | **18.1%** | `sync_written`/`dbt_sync_all` **63–78 ms** (`43–51` user `ic ivau` + `20–27` kernel), `stage_mapped` **48–53 ms** (`39–42` user + `6–14` W^X faults), `dbt_run`/`publish` **54–65 ms**, `dbt_link_block` **24–27 ms**, `dbt_table` **8–14 ms** |
| **`task::load_disk`** (`<= 16 MiB` sync prewarm; `libxul.so` async) | 31 ms (2.6%) | **33 ms** (runs 30 / 36) | **2.8%** | `appine_dbt_prewarm_validated` ~30 ms; background `appine-dbt-load` runs **32–33 ms** on sibling core (0 ms critical path) |
| **DBT live translation** | 23 ms (1.9%) | **26 ms** (runs 29 / 23) | **2.2%** | `dbt_plan_group`, `scan_block`, `dbt_translate_insn` |
| **`Mm::sync_except`** (incl. Wave 7c `sync_ro_sources`) | 9 ms (0.7%) | **12 ms** (runs 10 / 13) | **1.0%** | `sync_ro_sources` / `prefill_ro_sources` = **0–2 ms** (negligible) |
| **All other Appine kernel syscalls** | 55 ms (4.6%) | **49 ms** (runs 45 / 52) | **4.1%** | `syscall::dispatch` (`Shared::lock` 8 ms) |
| **Parent main-thread total CPU** | **1,204 ms** | **1,199 ms** (runs 1,203 / 1,195) | **100%** | — |
| **Parent off-CPU wall gap** (`wall - main CPU`) | 227 ms (1,431 ms wall) | **245 ms** (**1,444 ms** wall) | **17.0% of wall** | 7 gaps >= 10 ms totaling `130.4 ms` (`forkserver` + `glycin-svg` `[450..520 ms]`, initial WebRender `[1,075..1,154 ms]`) |

**Unbiased & instruction-level `FULL_ANIM` `Renderer` (`guest-67`) breakdown (`80b4f0bd`):**

- **Unbiased `full1_nomap` (`4,218` total samples)**: `Renderer` accounts for **81.8%** of total CPU (`3,451` samples), running **98.90%** inside translated JIT (`3,413` samples; host kernel `0.70%`, Appine kernel `0.29%`, DBT runtime `0.20%`, **0%** stalls).
- **Post-flush `full2_map` (`3,392` `Renderer` JIT samples across `199` unique blocks)**: concentration is **Top 5 = 44.6%**, **Top 10 = 63.9%**, **Top 20 = 76.9%**, **Top 50 = 91.2%**. Decoding all Top 50 matched blocks directly from `libxul.so.dbt` (`3,061 / 3,392 = 90.2%` of all `Renderer` JIT) and classifying every sampled host instruction (`DEFAULT` regset: `CPU=x28`, `SP=x26`, `T0=x16`, `T1=x17`, `T2=x27`) yields the exact split between real guest compute and remaining DBT overhead:

| Category | Samples (Top 50) | Share of Top 50 JIT | Key Instructions / Hot Sites |
|---|---:|---:|---|
| **[Guest] Memory loads/stores** (host ptr + `fast_loop` direct) | **997** | **32.58%** | `ldr/str q*/s*/h*` (`26.14%` grouped/host-ptr + `6.44%` `fast_loop` direct) |
| **[Guest] Integer / address compute** | **717** | **23.42%** | Shader index/loop arithmetic |
| **[Guest] Branches & chaining** | **198** | **6.47%** | Guest conditional/loop branches & direct block chains |
| **[Guest] SIMD / FP compute** | **197** | **6.44%** | `fmov`, `fmla`, `mul`, `tbl`, `uxtl` |
| **[Guest] `.rodata` literal loads** (Wave 7c) | **3** | **0.10%** | `ldr d4/q0, literal` |
| **Subtotal — Actual Guest Work** | **2,112** | **69.00%** | — |
| **[DBT] Soft-TLB lookup & verify** | **~600** | **~19.6%** | `ldp x17, x27` (**533 = 17.41%**), plus `eon`/`cbnz`/addr/branch (`~2.2%`) |
| **[DBT] Block entry checks** | **168** | **5.49%** | `dbt_fp_loaded` (**104 = 3.40%**), `pending` (**50 = 1.63%**), `nwatch` (**14 = 0.46%**) |
| **[DBT] Indirect / `RET` (`dbt_rs` + jump cache)** | **120** | **3.92%** | `str/ldr [x28,#400]` (**67 = 2.19%**), `ldp x16, x27` (**45 = 1.47%**), `br` (**8 = 0.26%**) |
| **[DBT] `SP` 16-byte alignment check** | **32** | **1.05%** | `and x17, x26, #0xf` |
| **[DBT] `dbt_groups[]` spill/reload** | **8** | **0.26%** | Virtually eliminated by Wave 7a (was `4.81%`) |
| **Subtotal — DBT Overhead** | **949** | **31.00%** | — |

**Exact breakdown of the `533` soft-TLB `ldp` samples (`17.41%` of `Renderer` JIT):**
- **`UNGROUPED | READ | NON-SP`** — `137` samples (`4.04%` of all JIT): led by `#1 g_7fff9b4968e0`'s 8 bilinear texture gather `ldr h*, [x*]` loads (`60` samples) and 2 `__stack_chk_guard` pointer derefs (`32` samples).
- **`GROUP | READ/WRITE | NON-SP`** — `155` samples (`4.57%` of all JIT): per-block group-leader TLB probes for `[x0]`, `[x19]`, `[x24]`, etc. (`116` read + `39` write).
- **`SP (x26)` stack-page TLB probes** — `149` samples (`4.39%` of all JIT): `97` `GROUP WRITE SP` + `23` `GROUP READ SP` + `29` `UNGROUPED READ SP` (single hottest site: `#4 g_7fff9b5f4ee0+0x158` at `32` samples).
- **`CONST_PAGE` non-`.rodata` `ADRP+LDR` probes** — `83` samples (`2.45%` of all JIT): `43` ungrouped + `40` group, traced via `readelf` to `libxul.so`'s **GNU RELRO `.got`** (`0x7fff9c426680` `__stack_chk_guard` in `#1` [23 samples], `#2` [6], `#7` [7]) and mutable `.bss`/`.data` globals (`0x7fff9c54e000` in `#10`, `#11`, `#15`).

**Two dominant hotspot structures & Wave 8 Pareto outlook:**
1. **`#1 g_7fff9b4968e0` (`644` samples = `18.99%` of all `Renderer` JIT, `ng=196, nh=412, mem=21, grp=6`)**: A 196-insn leaf function called via direct `BL` (`#23 g_7fff9b5f4e38`) on every pixel quad, spending **36.3% (`234 / 644`)** in pure DBT overhead — `154` soft-TLB samples (`60` across 8 same-texture `ldr h` gathers + `55` across `.got` & `__stack_chk_guard` stack canary = `1.62%` of all `Renderer` JIT), `49` `dbt_rs` `RET` samples (`1.44%`), and `31` entry-check samples (`0.91%`).
2. **`#4 -> #2 -> #6 -> #3 -> #7 -> #14` (`31.8%` of all `Renderer` JIT)**: `0x7fff9b5f5168..5fb0` is a single **924-instruction** straight-line SWGL shader split into 4 blocks (`#2/#6/#3/#7`, `24.2%` of JIT) solely by `MAX_BLOCK_INSNS = 256`, re-running entry checks (`23` samples) and `[sp]`/`[x19]` group-leader TLB probes (`36` samples) at every 256-insn cut.
3. **Actionable Wave 8 candidates**:
   - **Startup track (`WARM_STARTUP` `1.44 s -> ~1.30 s`)** *(Implemented in #16 below)*: Leverage the ~200 ms idle sibling-core window after `appine-dbt-load` (`33 ms`) during `ld-musl` relocations to batch-prewarm startup-tagged `libxul.so.dbt` blocks within the 128 MiB code-cache budget in one bulk `ic ivau` sweep, targeting the **`217 ms` (`18.1%`)** materialization/`sync_written` (`63–78 ms`)/dispatch budget.
   - **Tier 1 `FULL_ANIM` track (`29.0 fps -> ~30.5–31.5 fps`, >90% of native SWGL's `33.9 fps`)**: (a) dedicated 1-entry hot-cache-line `SP` stack-page TLB fast-path (`4.39%` of JIT, also helps startup); (b) raising/continuing past `MAX_BLOCK_INSNS = 256` on large straight-line blocks (`#2..#7`, ~1.5–2%); (c) same-page speculative TLB reuse across ungrouped dynamic gathers (`#1`'s 8 `ldr h` = 60 samples) or leaf-call `BL`/`RET` inlining (`#23 -> #1`, 80 samples); (d) evaluating live-RAM RELRO `.got` folding (taking care not to break `.dbt` disk-cache hits).
   - **Architecture / verification track**: Physical Android Adreno/Mali verification of Wave 1 #2 (`appine-gles`) & Wave 2 #5 (touchpad scroll), and hardware-accelerated compositing (`zwp_linux_dmabuf_v1`) to break past SWGL's `33.9 fps` ceiling to `60 fps`.

---

### 16. Wave 8: Startup-Tagged Priority Merge and Lock-Free-Staged Background Prewarming of Large Mapped `.dbt` Images (Route 1)

**Severity**: High (`WARM_STARTUP`, multi-process large-binary startup latency)
**Status**: Implemented (`809b9d41`; verified via clean alternating A/B, unbiased `perf`, full workspace tests, `lockstep`, and `appine-bench`)
**Modules**: `engine/dbt`, `engine/dbt-opt`, `kernel/dbt-cache` (`core/engine/include/appine/engine.h`, `core/engine/src/lib.rs`, `core/engine/src/c/{dbt_internal.h,dbt.c,dbt_cache.c,dbt_disk.c,dbt_trace.c}`, `core/kernel/src/dbt_cache.rs`)

**Root cause & opportunity (from Post-Wave 7 `warm_nomap.data`):**
- Large (`> 16 MiB`) `.dbt` images like `libxul.so.dbt` (`~154 MiB` on disk) were excluded from eager prewarming to avoid overflowing the 128 MiB code cache, leaving Parent (`295,797` unique `libxul.so` blocks, `~95 MiB`) and `forkserver` (`127,084` blocks, `~45 MiB`, `83.8%` overlap with Parent) to materialize blocks on demand via `install_mapped_direct`.
- On-demand materialization cost **202 ms (`16.8%`)** on Parent's main thread (`81 ms` `sync_icache`, `71 ms` `dbt_dispatch_link`, `50 ms` `mapped_direct_mat`) and **70 ms (`42.2%`)** on `file:// Content`'s main thread (`30 ms` dispatch/link, `27 ms` direct stage, `13 ms` `sync_icache`), even though `"appine-dbt-load"` finished at `t = 87 ms` leaving a **~207 ms** idle sibling-core window while `ld-musl` ran ELF relocations before `libxul.so` first executed at `t = 294 ms`.

**Design & implementation:**
1. **Startup-generation tagging & deterministic 4-tier merge ordering (`dbt_internal.h`, `dbt.c`, `dbt_cache.c`, `dbt_disk.c`)**:
   - Repurposed 1 bit of `struct block::nguest` (`11 -> 10` bits, `_Static_assert(MAX_BLOCK_INSNS <= 1023)`, keeping `sizeof(struct block) == 32`) as `startup : 1`, added `FLUSHED_FLAG_STARTUP` (bit 63 of `flushed_block::meta`) and `RECORD_FLAG_STARTUP` (`1 << 3`), and recorded `d->startup_gen = d->generation` on `appine_dbt_new` (including pooled reuse).
   - `export_source_stream` exports `flushed_items` (pre-flush startup blocks) before post-flush `blocks`. `appine_dbt_merge_images` and `appine_dbt_export_source(..., base)` sort output records into 4 deterministic tiers using in-memory `origin` (keeping `merge(img, img) == img` byte-for-byte idempotent): (1) startup in both images (common across Parent + forkserver), (2) startup in the larger-startup-count image (Parent), (3) startup in the smaller-startup-count image (forkserver), (4) non-startup blocks.
2. **4-phase lock-free-staged background prewarmer (`appine_dbt_prewarm_mapped`, `appine_dbt_cancel_bg_prewarm`, `dbt_trace_emit_bg_prewarm_trampoline`)**:
   - Converted `templates.mapped[]` entries to refcounted `struct mapped_template_image *` (`dbt_mapped_retain`/`dbt_mapped_release`) so concurrent `trim_dbt_pool` / image replacement cannot unmap an image mid-prewarm.
   - Clamps strictly to eagerly-mapped non-EOF file pages (`s->id[4] - s->id[2]`, refusing synthetic `vDSO` `id[0] == UINT64_MAX`), scans startup-tagged records unlocked up to `max_host_bytes` (Phase 1), reserves an exclusive `d->cache` slice + `prewarm_next_slot` trampoline slice under a short `d->lock` hold while leaving `BG_PREWARM_HEADROOM_WORDS = 16 MiB` and incrementing `d->bg_prewarm_active` so `flush_world` waits via `others_running` (Phase 2), stages host code, links intra-batch edges (emitting lock-free prewarm trace trampolines via `dbt_trace_emit_bg_prewarm_trampoline`), and runs `dbt_sync_range` in 2 MiB abortable chunks completely unlocked on the sibling core (Phase 3), then re-locks to unpin, re-verify state (`ro_immutable_satisfies_mode` on current `d->ro_immutable`), batch-forward any raced live collisions via `struct syncs` (`dbt_sync_all`), retire rare concurrent memop/ungroup PCs individually via `dbt_retire_add`/`dbt_retire_flush`, and publish all blocks atomically with `from_disk = 1` and `startup = 1` (Phase 4).
3. **Kernel off-BKL scheduling (`core/kernel/src/dbt_cache.rs`)**:
   - `BG_PREWARM_MAX_HOST_BYTES = 80 << 20` (selected from a `48–96 MiB` empirical sweep on `WARM` + `INTERACTIVE`: `80 MiB` sits at the knee with `26 MiB` Parent code-cache headroom, `+7.7 MiB` `RssAnon`, and ~106 ms sibling-core runtime).
   - `install_loaded` attaches `BgPrewarm::WaitAsync(Weak<DbtSpace>, Arc<AsyncTemplateLoad>)` for `TemplatesAsync` (running immediately on the existing `"appine-dbt-load"` worker right after `import_dbt_mapped_templates` completes) or `BgPrewarm::Ready(Weak<DbtSpace>)` for already-imported images (spawning `"appine-dbt-prewarm"` tracked in `bg_loads`). `finish_load` dispatches prewarming off-BKL even on read-only stores; `enqueue_persist` calls `space.cancel_bg_prewarm()` before teardown.

**Clean alternating A/B verification on `/ltp` ext4 (frozen Wave 7 `80b4f0bd` vs. clean Wave 8, `BG_PREWARM_MAX_HOST_BYTES = 80 MiB`):**

| Metric | Wave 7 (`80b4f0bd`) | Wave 8 (Route 1) | Delta |
|---|---:|---:|---:|
| **`WARM` `ready` (6x A/B median)** | `1,435.7 ms` (`1,424.9–1,444.6` warm OS cache; `1,976.4` #1) | **`1,268.7 ms`** (`1,234.4–1,316.4`, **6/6 wins**) | **-167.0 ms (-11.6%)** |
| **`WARM` `window` (6x A/B median)** | `1,141.6 ms` (`1,131.6–1,148.4` warm OS cache) | **`1,035.3 ms`** (`1,012.4–1,049.7`, **6/6 wins**) | **-106.4 ms (-9.3%)** |
| **`WARM` on-demand `blocks` / `shared`** | `425,429` / `393,830` | **`110,771`** / **`80,503`** | **-74.0%** / **-79.6%** |
| **`WARM` `exits_chain` / `exits_lookup`** | `189,455` / `28,083` | **`90,340`** / **`9,967`** | **-52.3%** / **-64.5%** |
| **`WARM` `flushes`** | `0 / 6` | **`0 / 6`** | Unchanged |
| **`WARM` `VmRSS` / `RssAnon` / `POST_TRIM`** | `909.4` / `358.0` / `38.8 MiB` | **`932.1`** / **`365.7`** / **`38.9 MiB`** | `+22.7` / **`+7.7`** / `+0.1 MiB` |
| **`INTERACTIVE` `ready` (2x A/B)** | `1,515.8 / 1,427.3 ms` | **`1,281.2 / 1,304.2 ms`** | **-123 to -235 ms** |
| **`SMALL_ANIM` / `SCROLL` (2x A/B)** | `60.1–60.1` / `59.8–59.9 fps` | **`59.9–60.3`** / **`60.0–60.0 fps`** | Parity (`60 fps`) |
| **`FULL_ANIM_1` / `FULL_ANIM_2` (2x A/B)** | `28.3–28.5` / `28.3–28.5 fps` (`flushes=1`) | **`28.7–28.8`** / **`28.5–28.6 fps`** (`flushes=1`) | **+0.2–0.3 fps** (zero regression) |

**Unbiased `perf record -F 999 -e cpu-clock -g --call-graph fp` comparison (no `APPINE_PERF_MAP`):**
- **Parent main thread (`guest-2`)**: `mapped_direct_mat` dropped **`50 -> 5 ms` (-90.0%)**, `sync_icache` dropped **`81 -> 17 ms` (-79.0%)**, and `dbt_dispatch_link` dropped **`71 -> 22 ms` (-69.0%)** — cutting total materialization/sync/dispatch from **`202 -> 44 ms` (-158 ms / -78.2%)** and lifting pure JIT share from **`73.9% -> 86.3%`**.
- **`file:// Content` main thread (`guest-217`)**: `dbt_dispatch_link` **`30 -> 8 ms`**, `mapped_direct_mat` **`27 -> 7 ms`**, `sync_icache` **`13 -> 1 ms` (-92.3%)** — cutting materialization/sync/dispatch from **`70 -> 16 ms` (-77.1%)**, total child startup CPU from **`166 -> 112 ms` (-32.5%)**, and lifting child JIT share from **`47.6% -> 75.0%`**.
- **Background worker overlap**: `"appine-dbt-load"` ran `[65.1 .. 222.3 ms]` (`39 ms` import + `119 ms` Parent prewarm) inside `ld-musl` relocations; `"appine-dbt-prewarm"` ran `[465.1 .. 580.3 ms]` (`116 ms` forkserver prewarm), finishing **280 ms before** `file:// Content` began executing at `861.2 ms`.

**Non-GUI & correctness verification:** `cargo fmt --check`, `git diff --check`, macOS `cargo check -p appine-engine`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` (all suites pass including new unit & multithreaded race tests in `core/engine/tests/dbt/disk.rs` and `core/kernel/src/dbt_cache.rs`, excluding only the pre-existing Colima virtiofs Tier 0 `store_relatime` flake), `appine-lockstep --iterations 200000` (Default & `APPINE_DBT_REGS=go`, 0 mismatches), and `appine-bench` (**1.39x** geomean: `sha256` 1.06x, `lz` 1.89x, `sort` 1.44x, `crc32` 0.98x, `vm` 1.83x).

---

### 17. Wave 9: Direction A — General Tier 1 Codegen Optimizations (`9b` + `9c` + `9d` + `9e`)

**Severity**: Medium-High (`FULL_ANIM` JIT CPU efficiency, `.dbt` code-cache density, `WARM_STARTUP` polish)
**Status**: Implemented (`1e4bc467`; 4 kept sub-waves verified via alternating A/B, unbiased + mapped `perf`, and `appine-bench`; 2 regressed sub-waves reverted and documented below)
**Modules**: `engine/dbt`, `engine/dbt-opt` (`core/engine/src/c/{dbt_internal.h,dbt.c,dbt_translate.c,dbt_group.c,dbt_cache.c,dbt_disk.c,dbt_loop.c,dbt_trace.c}`, `core/engine/tests/{dbt.rs,dbt/disk.rs}`)

**Kept sub-waves (empirically validated):**
1. **Sub-wave 9b — Raised block, forward-branch, and group limits (`dbt_internal.h`, `dbt.c`, `dbt_translate.c`, `dbt_group.c`, `dbt_loop.c`)**:
   - Raised `MAX_BLOCK_INSNS` `256 -> 1023`, `MAX_FWD_BRANCHES` `32 -> 256`, `MAX_FWD_JOINS` `32 -> 128`, and `GROUP_MAX` `128 -> 256` (switching per-block bitsets to `BLOCK_BIT_WORDS` / `FWD_JOIN_WORDS`, widening `fwd_target`/`fwd_count`/`fwd_pending` to `uint16_t`, moving `struct alias_join_state` into `struct xlate`, and decoupling `FAST_LOOP_MAX_INSNS = 256` in `dbt_loop.c`).
   - Collapsed `#2/#6/#3/#7` SWGL shader (`0x7fff9b5f5168..5fdc`, 925 insns) from 4 artificially split blocks (`1,151` host words, 10 group-leader TLB `ldp`s) into **1 block** (`1,015` host words, 4 TLB `ldp`s) and shrank the converged `.dbt` disk cache by **`-20 MiB` (`273 -> 253 MiB`, `-7.3%`)**.
2. **Sub-wave 9c — FP-to-FP `dbt_fp_loaded` entry elision (`dbt_internal.h`, `dbt.c`, `dbt_cache.c`, `dbt_disk.c`, `dbt_translate.c`, `dbt_trace.c`, `tests/dbt/disk.rs`)**:
   - Non-memop FP blocks emit the 2-word `dbt_fp_loaded` check (`ldr wT0; cbz -> STUB_LOAD_FP`) at `code[0..1]` ahead of the 2-word `pending` kick check at `code[2..3]` (`x->fp_entry = true`, detected via immutable `code[1]` `cbz` in `dbt_code_has_fp_entry`), with `force_nwatch`/body at `code[4..]`.
   - Added `LINK_FP_LIVE = (1u << 29)` (`LINK_PROF_SKIP = LINK_FWD | LINK_NO_PROF`, hashed in `appine_dbt_cache_fingerprint`), bit-0 stub PC encoding for runtime `R_CHAIN`/`R_CHAIN_FWD` exits (stripped in `dbt_run`), and `emit_exit_stub_call_pad` (`fp_live = false` on `BL`/`BLR` return landing pads so callees that exit Tier 1 via `SVC` and clear `dbt_fp_loaded` still reload FP state on return). `dbt_link_entry_target` / `dbt_link_entry_target_known` target `code + 2` on FP->FP backward links and `code + 4` on FP->FP forward links; `dbt_retire_flush`, `dbt_revive`, `valid_entry`, and `bg_prewarm_forward_collisions_locked` cover both entry offsets.
   - Cached `item->fp_entry` inside `dbt_disk.c:stage()` (zero struct growth) so `link_bg_batch`/`link_batch` avoid ~900k executable-alias reads of `dst->code[1]` (which otherwise caused `+25–30 ms` `WARM` startup and `+22 MiB` `RssShmem` double-counting).
   - Cut Renderer `2_fp_loaded` samples by **`-65%` (`145 -> 51`)**.
3. **Sub-wave 9d — Same-file immutable leaf `BL` inlining (`dbt_internal.h`, `dbt.c`, `dbt_translate.c`, `dbt_cache.c`, `dbt_trace.c`)**:
   - `try_inline_leaf_bl` inlines a trailing direct `BL target` inside the same immutable `text_source` + `ro_immutable` (`HEADER_FLAG_RO_SELF`, `.dbt`-cacheable) for loop-free single-block leaves ending in `RET X30` (`caller_len <= LEAF_INLINE_MAX_CALLER = 128`, `callee_len <= LEAF_INLINE_MAX_CALLEE = 224`, skipping registered memops and exact `callee_has_nogroup` matches) under a strict code-cache bloat budget: tiny leaves (`callee_len <= 8 && mem_cnt <= 1`) OR SIMD/FP compute kernels (`fp_cnt >= 16`).
   - Filters caller `cands[]` targeting `>= caller_len` before re-running `resolve_fwd_branches`, emits architectural `x30 = call_pc + 4` before the callee, emits an `x30 == inline_ret_pc` (`STUB_RET_MISS`) guard at `RET X30` whenever the callee may write `x30`, and handles cross-page `R_UNGROUP` inside inlined callees in `dbt_ungroup(d, pc, site)` via an enclosing-`ro_folded`-caller scan **only** when neither `page_head` nor `dbt_trace_ungroup` already retired `site` (cutting an initial `128`-sample `dbt_ungroup` hotspot back to **`0` samples**).
   - **100% inlined `#1 g_7fff9b4968e0`** (`19.7%` of Renderer JIT, `ng = 196`) into all 4 hot callers (`0x7fff9b5f4e38`, `0x7fff9b6770f4`, `0x7fff9b677180`, `0x7fff9b6986ec`), cutting `#1` + callers samples/frame by **`-10.9%`** while adding only `+0.97 MiB` net code-cache footprint (`host_mib 123.4 < W8 123.8 MiB`, `flushes = 0` on `WARM`).
4. **Sub-wave 9e — Fault-precise dead `ADRP` elision (`dbt_translate.c`)**:
   - `adrp_is_dead_rodata` elides `ADRP Xd` (updating `konst` only) when every read of `Xd` before an unconditional overwrite in a straight-line non-faulting prefix is a verified foldable `.rodata` load within host/literal budgets, preserving exact architectural register state on any fault, branch, or side exit.

**Clean alternating A/B verification on `/ltp` ext4 (frozen Wave 8 `809b9d41` vs. final Wave 9):**

| Metric | Wave 8 (`809b9d41`) | Wave 9 (`9b+9c+9d+9e`) | Delta |
|---|---:|---:|---:|
| **Converged `dbt-cache` size** | `273 MiB` | **`253 MiB`** | **-20 MiB (-7.3%)** |
| **`WARM` `ready` (10 runs, 5x A/B median)** | `1,283.5 ms` (`0/10` flushes) | **`1,275.8 ms`** (`0/10` flushes) | **-7.7 ms** |
| **`WARM` `window` (10 runs, 5x A/B median)** | `1,042.8 ms` | **`1,036.3 ms`** | **-6.5 ms** |
| **`WARM` `user` CPU (median)** | `2.30 s` | `2.31 s` | Parity |
| **`FULL_ANIM` (`full_only`, 5x A/B, 10 wins)** | mean `28.41`, med `28.40 fps`, `p50 33.55 ms` | mean **`28.45`**, med **`28.50 fps`** (**7/10 wins**), `p50 33.50 ms` | **+0.10 fps med** |
| **`FULL_ANIM` (`interactive`, 2x A/B, 4 wins)** | `27.7 / 28.2 / 27.8 / 27.7` (mean `27.85 fps`) | **`28.0 / 28.8 / 29.0 / 28.9`** (mean **`28.68 fps`**, **4/4 wins**) | **+0.83 fps (+3.0%)** |
| **`SMALL_ANIM` / `SCROLL` (`interactive`, 2x A/B)** | `60.0–60.0` / `59.5–60.0 fps` | **`60.1–60.2`** / **`59.4–59.8 fps`** (`j50=0`) | Parity (`60 fps`) |
| **Unbiased `perf` total JIT samples (`full_only`)** | `13,756` | **`13,013`** | **-743 (-5.4% JIT CPU)** |
| **Mapped `perf` Renderer samples/frame (`9c -> 9d`)** | `36.5 / frame` | **`35.0 / frame`** | **-4.1% / frame** |
| **Final unbiased `perf` `dbt_ungroup` (`FULL_ANIM_2`)** | — (`128` pre-fix) | **`0` samples (`0.00%`)** | Eliminated |

**Mapped `perf` Renderer DBT-overhead reduction (`W9c` -> `W9d`, and vs. Wave 8):**
- `2_fp_loaded` (`dbt_fp_loaded` checks): **`145 -> 51` samples (`-65%`)**
- `1_entry_kick` (`pending` kick checks): **`-27%`**
- `3_call_ret_rs` (shadow return stack `BL`/`RET`): **`-15%`**
- `4_indirect_jc` (indirect / jump cache): **`-36%`**
- `7_grp_slot_spill` (`dbt_groups[]` spill/reload): **`-73%`**
- `#1 g_7fff9b4968e0` + 4 hot callers: **`-10.9%`** samples/frame; under `perf`, `FULL_ANIM` jumped `27.6–28.2 -> 29.0–29.2 fps` (`j50 9/6 -> 3/4`).

**Why `-4.1%` to `-5.4%` JIT CPU yields modest `FULL_ANIM` FPS gains (60 Hz VSync quantization shelf):**
- On a 60 Hz display (`16.67 ms` tick), nearly all `FULL_ANIM` frames finish in `22–31 ms` and quantize onto the 2-VSync shelf (`33.33 ms = 30.0 fps`). Only the ~5 frames/window near the `33.33 ms` boundary drop from 3 VSyncs (`50 ms`) to 2 VSyncs (`33.3 ms`). Reaching the next shelf (`16.67 ms = 60 fps`, as Native SWGL does on lighter frames to reach `33.9 fps`) requires cutting per-frame render time by ~35% — more than the entire remaining ~25–27% Tier 1 DBT overhead. Breaking past the 30 fps VSync ceiling therefore requires **Direction B (GPU/Venus acceleration via `zwp_linux_dmabuf_v1`)** or a Tier 2 optimizing compiler, not further micro-tuning of Tier 1.

**Non-GUI & correctness verification:** `cargo fmt --check`, `git diff --check`, macOS `cargo check -p appine-engine`, `cargo clippy --workspace --all-targets -- -D warnings`, full workspace tests (**1,359 passed, 0 failed** across `appine-engine` [incl. 4 new Wave 9 tests in `core/engine/tests/dbt.rs`: large 360-insn / 45-join / 140-group block, FP-to-FP skip + post-SVC call landing pad + retire/revive, same-file immutable leaf `BL` inlining + `x30` tamper + cross-page `R_UNGROUP` + `.dbt` round-trip + revocation, and fault-precise dead `ADRP` elision], `appine-hal`, `appine-kernel`, `appine-lockstep`, `appine-run`, and `appine-wayland`, excluding only the pre-existing Colima virtiofs Tier 0 `store_relatime` flake), `appine-lockstep --iterations 200000` (Default & `APPINE_DBT_REGS=go`, 0 mismatches), and `appine-bench` (**1.42x** geomean: `sha256` 1.06x, `lz` 1.90x, `sort` 1.50x, `crc32` 1.03x, `vm` 1.87x).

---

### Physical Android Device Verification (Samsung Galaxy S23 / Adreno 740, `1e4bc467`)

We verified the full Android Wayland GUI stack and profiled `appine-gles` + Firefox 160.0 end-to-end on a physical **Samsung Galaxy S23 (`SM-S9110`)**: Android 16 (API 36), `arm64-v8a`, 4 KiB host pages, Snapdragon 8 Gen 2 (3× Cortex-A510 @ 2.0 GHz + 4× Cortex-A715/A710 @ 2.8 GHz + 1× Cortex-X3 @ 3.36 GHz, `walt` governor, ~30–35 °C cool), Qualcomm **Adreno 740** (`OpenGL ES 3.2 V@0676.77.1`), `1080x2340@120 Hz` panel (`1080x2197` usable `SurfaceView`, `1104x2198` Firefox `wl_shm` surface), running the debug APK (`--profile release --features test-hooks,borrow-check`) at `1e4bc467`.

**1. End-to-end `DisplayTest` verification (`network=true`, `guiHeavy=true`):**
- All **11 / 11 Alpine `DisplayTest` cases passed** on the S23: `disabledByDefault`, `lazyThreadLifecycleAndProfileEnv`, `toggleRestartsKernel`, `alpineWestonSimpleShmAndFootRenderPixels`, `alpineFootInputImeExtraKeysAndTouchpad`, `alpineClipboardSwitcherScaleAndPrivacy`, `alpineAppineX11RootfulXwayland`, `alpineGtk3AndGtk4AppsPopupsImeClipboard`, `alpineMpvVideoAndAlsaAudio`, `alpineXwaylandDesktopAndX11Apps`, and `alpineFirefoxWayland` (0 BKL stalls).
- *Observed upstream flake*: On the first run of `alpineMpvVideoAndAlsaAudio`, `mpv --vo=wlshm` hit an intermittent upstream resize race (`Resizing due to xdg from 540x608 to 1080x1920` immediately before frame 1 -> `Assertion failed: x1 <= img->w && y1 <= img->h` in `mp_image_crop`); re-running passed cleanly (`exit=0`, `Dropped: 1`).

**2. Adreno 740 `appine-gles` stage timings (temporary instrumentation, 2 live Firefox interactive runs, then reverted):**
- **Pre-VSync full-frame upload (`1104x2198` RGBA8, 9.7 MiB, `780–810` frames)**: **p50 `0.79–0.82 ms`**, p95 `1.42–1.80 ms` (first-alloc `glTexImage2D` `5–16 ms`; steady-state ping-pong `glTexSubImage2D` sub-millisecond). `100%` zero-copy mapped (`793–869 / 793–869`, `fallback = 0`), `635–668` ping-pong slot flips.
- **Pre-VSync partial upload (`1024x512` / `1101x293` / `512x107`, `13–59` frames)**: **p50 `0.07–0.18 ms`**, p95 `0.53–1.63 ms`.
- **Post-VSync `present` (`702–712` frames)**: `up` **p50 `22–25 us`** (p95 `48–51 us`), `draw` **p50 `158–168 us`** (p95 `249–297 us`), `swap` **p50 `396–409 us`** (p95 `746–881 us`), **total p50 `0.60–0.63 ms`**, **p95 `1.16–1.23 ms`** — **< 8%** of an 8.33 ms (120 Hz) frame budget, with `opaque_fs = 100%`, `drawn = 1,132–1,159 / 1,832–1,869` layers (main view `1/2`), and **`gl_err = 0`** on every frame.
- **Callback-only `vsync_only` (`973–981` ticks)**: **p50 `25–27 us`**, p95 `53–54 us`, **0 swaps** (plus `4` `noop_skips`).

**3. Physical S23 Firefox 160.0 benchmark (`1080x2197@120 Hz`, converged `198 MiB` `libxul.so.dbt`, debug APK w/ `borrow-check`):**

| Scenario | Galaxy S23 (Adreno 740, 120 Hz, debug APK) | Notes |
|---|---:|---|
| **`COLD` (warm `.dbt`)** | window `5.99–6.54 s` / ready **`7.81–8.27 s`** | Cold UFS `appine-dbt-load` (`198 MiB`): `635 ms`; `prewarm_mapped`: `314 ms` (`224.6k` blocks) |
| **`WARM` (`WARM_1` / `WARM_2`)** | window `3.51–3.78 s` / ready **`4.58–4.79 s`** | Warm OS cache `appine-dbt-load`: `99–104 ms`; `prewarm_mapped`: `236–284 ms` (`224k–237k` blocks); `VmRSS 1.29–1.60 GiB` (process-wide incl. ART/UI), `POST_TRIM VmRSS 405–468 MiB` (`RssFile 76–109 MiB`) |
| **`SMALL_ANIM`** (140×140 box) | **`74.8 fps`** (`p50 9.0 ms`, `p95 25.0 ms`) in Run 1; `34.3 fps` (`p50 17.0 ms`) in Run 2 | Runs above 60 fps on the 120 Hz panel when undisturbed by post-load background work |
| **`SCROLL`** (190 finger axis events + `axis_stop`) | **`69.6 fps`** (`p50 9.0 ms`, `p95 33.0 ms`, `j50=1`) w/o card blur; `25.5 fps` (`p50 9.0 ms`, `p95 100 ms`) w/ 12 px card `box-shadow` | Exceeds 60 fps on 120 Hz S23 without heavy multi-card Gaussian blur shadows |
| **`FULL_ANIM`** (full-viewport SWGL repaint) | **`10.9 fps`** (`p50 92 ms`) w/o card blur; **`6.5–7.4 fps`** (`p50 134–141 ms`) w/ 12 px `box-shadow` | Pure SWGL CPU ceiling at `1104x2198` (`appine-gles` itself is only `0.60 ms`) |
| **`TYPING`** (23 keys via `wl_keyboard`) | **23/23 keys** land in next 8.33 ms VSync (`max 4.4–7.9 ms`) | Sub-frame response on 120 Hz display |

**4. Two new physical-Android optimization findings discovered on the S23:**
1. **Multi-library `BG_PREWARM_MAX_HOST_BYTES` budget overflow *(resolved)***: On a store with multiple `> 16 MiB` `.dbt` images (`198 MiB` `libxul.so.dbt` + a `25 MiB` library prewarming another `48.6k` blocks), applying `BG_PREWARM_MAX_HOST_BYTES = 80 MiB` *per library* rather than *per `DbtSpace`* consumed ~100 MiB of the 128 MiB code cache before Firefox finished launching, causing `+1` capacity flush on `WARM_1` and `+2` flushes on `WARM_2 + INTERACTIVE` (vs. `0` on Colima's Firefox-only store). Fixed by tracking cumulative `d->bg_prewarm_words` on `struct appine_dbt` (clamping Phase 1 scan and Phase 2 reservation against `max_host_bytes / 4 - d->bg_prewarm_words`, rewinding alongside `d->used_words` on Phase 4 abort/tail-trim, and resetting to `0` in `dbt_flush_locked`).
2. **Mobile big.LITTLE scheduling + SWGL CPU ceiling**: Sampling `/proc/self/task/*/stat` during `FULL_ANIM` caught Firefox Parent's main thread (`guest-879`) scheduled on `cpu0` (Cortex-A510 LITTLE @ 2.0 GHz) and `Renderer` (`guest-938`) on `cpu6` (Cortex-A710 @ 2.8 GHz, not Cortex-X3 `cpu7` @ 3.36 GHz). Even on a big core, SWGL full-viewport rasterization at `1104x2198` takes `92–141 ms` (`7–11 fps`) while `appine-gles` takes only **`0.60 ms`** — confirming **Direction B (`zwp_linux_dmabuf_v1` + Venus GPU)** as the decisive lever for smooth real-device mobile GUI rendering.

---

### Ruled-Out Hypotheses

- **Wayland `wl_shm` zero-copy fallback**: Zero fallback hits occurred on Appine (`zero_copy = 100%`, `fallback = 0` across every phase). `ShmGuard` / `PinnedMemfd` from `5c5ec746` is working as intended.
- **`appine-wayland` compositor CPU cost**: Average `snapshot()` took 4-7 us and `finish_frame_upload()` took 9-14 us; the compositor worker thread is negligible.
- **Large damage area on `SMALL_ANIM`**: Native Firefox also emitted 99.2% dirty pixels on `SMALL_ANIM` and 100.0% on `FULL_ANIM`. This is Firefox's SWGL Wayland backend behavior, not an `appine-wayland` damage bug.
- **`Compositor` / `SwComposite` `kernel/futex` `sys`-time overhead**: Refuted after Waves 1–2 removed BKL contention and `memfd` shootdowns (`SwComposite` dropped from 65% `sys` to 0% `sys`, `Compositor` dropped to 4–13 ticks total, and `kernel/futex` is 0.02% of `WARM_STARTUP`).
- **High host syscall / VFS / `libc` overhead during `WARM_STARTUP`**: Refuted by unbiased (`WARM_NOMAP`) call-graph profiling at `ca867e02`. The earlier `el0_svc` / `sys_write` / `libc` spike was `dbt_perf_map` observer overhead (8.1% of main-thread samples under `APPINE_PERF_MAP=1`). Without `APPINE_PERF_MAP=1`, all non-`Mm::sync_except` Appine syscalls (VFS, SQLite, futex, IPC) total only **~35 ms (1.8%)** on Parent's main thread, and host `libc` is **2.7%** (mostly `dbt_template_fetch` `memcmp`).
- **Lowering `PREWARM_MAX_IMAGE_BYTES` from `16 MiB` to `2 MiB` to move `libgtk-3` / `libmozsqlite3` / `libglycin-2` / `glycin-svg` off eager prewarm**: Empirically refuted during Wave 5a (`+28 ms` `WARM` startup regression, `+76k` blocks, `+27k` `exits_chain`, `+21.8 MiB` `RssFile`, still `flushes = 1` in interactive) and reverted. Those `2–16 MiB` libraries execute most of their cached blocks during startup, so single-sync eager prewarming beats tens of thousands of per-block `R_CHAIN` exits and `sync_written` broadcasts.
- **Interactive `FULL_ANIM` ~400–450 ms frame stall caused by an in-phase `flush_world()` (and raising `CODE_CACHE_BYTES > 128 MiB`)**: Diagnostic `APPINE_DEBUG_FLUSH=1` instrumentation proved Parent's `flushes = 1` occurs during the 2.5 s post-load settle window *before* `SMALL_ANIM` starts (`used=128.00MiB/128MiB blocks=429137 dead=12610`), with zero `flush_world()` calls during `FULL_ANIM`. Post-Wave 5b `perf` profiling subsequently caught the true cause of the ~400 ms stall live: `dbt_flushed_invalidate_range_locked()` linearly scanning all ~400k capacity-flushed entries under `d->lock` on every SpiderMonkey JIT invalidation (#14). Moreover, `CODE_CACHE_BYTES <= 128 MiB` is a hard AArch64 ISA `B`-instruction range invariant (`_Static_assert` in `dbt_internal.h`), so code-cache headroom must come from reducing bloat rather than exceeding 128 MiB.
- **Wave 5b ruled-out Tier 1 micro-optimizations** (all empirically A/B-tested on `4d14fc94` and reverted):
  - *Folding SP 16-byte alignment check into the TLB tag check (`orr T1, T1, SP_HOST, lsl #60` + `REFILL_SP_ALIGN`)*: Saved code size and eliminated `WARM` flushes (`-45 MiB VmRSS`), but regressed `FULL_ANIM` by **`+4.5 ms/frame`** (`p50 35.9–39.4 -> 42.8–47.5 ms`, `24.5–25.1 -> 22.8–24.0 fps`) with `0 ms` win on `WARM` because serializing `orr` lengthened the `ldp -> eon -> cbnz` critical path (whereas the standalone `and x17, x26, #0xf; cbnz` runs in parallel).
  - *Shrinking `APPINE_TLB_ENTRIES` from `4096` (128 KiB) to `1024` (32 KiB, `TLB_BITS = 10`)*: Saved `-15 MiB RssAnon`, but regressed `WARM` startup by **`+20–30 ms`** (`1462 -> 1492 ms`) and slightly hurt `FULL_ANIM` (`24.8 -> 24.4 fps`) from higher 4 KiB direct-mapped conflict misses, confirming `ldp [tlb]` samples reflect TLB check count/dependency latency rather than L1D capacity thrash.
  - *Disabling `dbt_mapped_trace_hint_allows` to unblock SWGL trace compilation*: Zero effect on `FULL_ANIM` (`traces = 41–46` vs. `43–44`, `24.4–24.5 fps` flat) because Firefox's multi-threaded `nthreads > 1` execution skips runtime `dbt_trace_maybe_trampoline` and the main SWGL loop (`~350` insns) exceeds `TRACE_MAX_INSNS = 256`.
  - *Skipping the 2-word `dbt_fp_loaded` check on FP->FP forward links (`LINK_FP_LIVE`, target `code + 4`)* (Wave 5b): Flat in Wave 5b when only forward links skipped and `code[0..1]` held the kick check; revisited in Wave 9c by placing `dbt_fp_loaded` at `code[0..1]` ahead of the kick check so *both* backward (`code + 2`) and forward (`code + 4`) FP->FP edges skip it (cutting `2_fp_loaded` samples `-65%`).
- **Wave 9 (Direction A) ruled-out / deferred Tier 1 experiments** (all empirically evaluated on `809b9d41` and reverted/deferred):
  - *Wave 9a — 1-entry hot `SP` stack-page TLB (`dbt_sp_tlb`)*: Reverted. Whenever a hot call frame straddled a 4 KiB stack page boundary, `dbt_sp_tlb` ping-ponged into `d->refill` and suffered indirect `br T1` mispredicts, regressing `FULL_ANIM` by **`-0.9 fps`** and `WARM` startup by **`+7 ms`**.
  - *Wave 9c-1 — Dynamic-gather speculative same-page read TLB reuse (`emit_gather_tlb_check` / `STUB_GATHER_TLB`)*: Reverted. Replacing the 6-insn L1D-hot `tlb[]` lookup with a 6-insn serial page-match check (`sub+add+orr+lsr+cbnz+and`) mispredicted across bilinear texture row `y`/`y+1` 4 KiB page boundaries; `FULL_ANIM` regressed **`-0.24 fps`** (`28.90 -> 28.66 fps`) with `max = 64.5–84.1 ms` spikes, and `#1`'s 8 gathers stayed flat (`124` vs. `127` scaled samples).
  - *Unbounded `<= 224`-insn leaf `BL` inlining*: Inlined 66k call sites across `libxul.so`, adding **`+39.4 MiB`** net code bloat that overflowed the 128 MiB `CODE_CACHE_BYTES` budget (`flushes = 3` on `WARM`). Replaced in Wave 9d by the bloat-gated budget (`(callee_len <= 8 && mem_cnt <= 1) || fp_cnt >= 16`), which added only `+0.97 MiB` while capturing 100% of `#1` + 433 SIMD/FP kernels + 5,472 tiny getters (`flushes = 0`).
  - *Live-RAM GNU RELRO `.got` folding (`__stack_chk_guard` etc.)*: Deferred out of Wave 9. Folding RELRO `.got` without `.dbt` persistence would invalidate disk-cache hits across tens of thousands of `-fstack-protector-strong` / `.got` blocks (regressing `WARM_STARTUP`), while persisting requires per-run RELRO page hashing and multi-member `CodeGroup` validation.

---

## Prioritized Pareto Optimization Roadmap

Every item below targets a measured bottleneck without lowering rendering resolution, degrading visual sharpness, or regressing correctness.

| Wave | Item | Status | Target Modules | Primary Scenarios Improved | Verification Path |
|---|---|---|---|---|---|
| **Wave 1** | **1. Eliminate `Socket Thread` `ppoll`/`recvfrom`/`getpeername` BKL contention** | Done (`a956e6b7`) | `kernel/process`, `kernel/net`, `kernel/pipe`, `kernel/files`, `kernel/poll` | Cold/warm startup, `SMALL_ANIM` FPS & jank, `TYPING` tail latency, battery | Headless Firefox harness (`bkl_wait`, lock rate), `difftest`, `gvisor-inet-*`, `ltp` |
| **Wave 1** | **2. Fix `appine-gles` no-op swaps, 2x opaque overdraw, and post-VSync `glTexSubImage2D` stall** | Done (`d6fe729e`, emulator + Galaxy S23 Adreno 740 verified) | `wayland`, `android/native` | All Android GUI apps (frame time, 60/120 fps pacing, GPU/SF load) | Emulator `appine-gles` + Galaxy S23 Adreno 740 (`present` p50 0.60–0.63 ms, full upload p50 0.79–0.82 ms, `vsync_only` p50 25–27 us, 0 GL errors, 11/11 Alpine `DisplayTest` pass); Mali verification pending |
| **Wave 2** | **3. Reduce `madvise(MADV_DONTNEED)` / `munmap` BKL shootdowns** | Done (`3a3fe189`) | `kernel/store`, `kernel/files`, `kernel/mm`, `kernel/mmu` | `SCROLL`, `SMALL_ANIM`, `FULL_ANIM`, `TYPING`, `WARM_STARTUP` | Headless Firefox harness (`shootdown` 78–342x faster), `cargo test` (1,362 pass), `ltp` (43 pass) |
| **Wave 2** | **4. Prevent single-`.so` overlap from evicting whole processes out of `CodeGroup`** | Done (`38578d5c`) | `kernel/mmu`, `kernel/dbt-cache`, `engine/dbt` | Cold/warm startup (on `/ltp` local ext4), new tab latency, multi-process RSS | Headless Firefox harness (4-tab `VmRSS` -124 to -446 MiB, `RssShmem` -14–43%, 0 late evictions), `cargo test --workspace` |
| **Wave 2** | **5. Add `wl_pointer.axis_stop` and atomic X/Y `wl_pointer.frame`** | Done (`6c2037fc`) | `android/display`, `wayland`, `android/native` | Touchpad scrolling smoothness & kinetic fling in Firefox/GTK/Qt | `DisplayInputUnitTest` (10 pass), `appine-wayland` (35 pass), emulator `DisplayTest` (`foot` touchpad + `firefox` pass) |
| **Wave 3** | **6. Profile `Renderer` (SWGL) DBT hot loops and `Compositor`/`SwComposite` futex `sys` overhead** | Done (profiled; futex refuted, SWGL flat) | `engine/dbt`, `engine/dbt-opt`, `kernel/futex` | `FULL_ANIM` FPS ceiling, heavy software-rendered apps | `APPINE_PERF_MAP=1` + `perf` at `6c2037fc` (`SwComposite` 0% sys; `Renderer` 96.8% in 313 flat SWGL blocks) |
| **Wave 3** | **7. Eliminate startup `TABLE_LIMIT` flushes, 32 MiB `.dbt` truncation, warm-pool eviction, and cold-block translation overhead** | Done (`ca867e02`) | `engine/dbt`, `kernel/dbt-cache` | Cold/warm startup (Firefox and other large binaries), multi-process translation churn | Headless Firefox harness on `/ltp` (`WARM` 1.89–1.98 s [-27–38%], `COLD` 2.80–3.11 s [-18–34%]), `appine-bench` (1.42x), `cargo test --workspace` (1,370 pass), `lockstep` (200k Default+Go) |
| **Wave 4** | **8. Skip `Mm::record_disk_sources` and `CodeGroup` scans on anonymous JIT `mprotect` flips** | Done (`0c910c0f`) | `kernel/mm`, `kernel/mmu`, `kernel/dbt-cache` | `WARM_STARTUP`, `COLD_STARTUP`, JS-heavy pages (SpiderMonkey/V8 W^X JIT) | Headless Firefox A/B (`WARM_FRESH` mean 1,751 -> 1,638 ms [-113 ms], Parent `Mm::sync_except` 70 -> 6 ms [-91.4%], `t > 200 ms` 68 -> 2 ms), `cargo test --workspace`, `difftest` (`shared-code`, `vdso`, `node`, `java`, `rewrite`, `protected`, `mremap-dup`) |
| **Wave 4** | **9. Persist Parent startup `libxul.so` blocks across shutdown flushes and lift 96 MiB host-byte cap for template-import-only `.dbt` images** | Done (`df62dd86`) | `kernel/dbt-cache`, `engine/dbt` | `WARM_STARTUP`, `COLD_STARTUP` (warm `.dbt`), large multi-process binaries | Headless Firefox A/B (`WARM_FRESH` mean 1,896 -> 1,684 ms [-213 ms / -11.2%], Parent `libxul.so.dbt` coverage 43.4% -> 99.2%, Union 46.3% -> 98.7%, Parent `live_translate` 176 -> 43 ms [-75.6%]), `appine-bench` (1.41x), `lockstep` (200k Default+Go), `cargo test` |
| **Wave 4** | **10. Replace `read_image` `Vec` copy with read-only `mmap` and zero-copy or async `import_dbt_templates`** | Done (`709bd83d`) | `kernel/dbt-cache`, `engine/dbt`, `kernel/boot` | `WARM_STARTUP`, `COLD_STARTUP` (warm `.dbt`), startup peak & steady-state `RssAnon` | Headless Firefox A/B (`WARM_FRESH` mean 2,055 -> 1,874 ms [-181 ms / -8.8%], `window` 1,654 -> 1,480 ms [-174 ms / -10.5%], `COLD` warm-`.dbt` 2,541 -> 2,340 ms [-201 ms], `RssAnon` 560 -> 372 MiB [-188 MiB / -33.5%], `trim_memory()` `RssFile` 341 -> 9.4 MiB), `appine-bench` (1.41x), `lockstep` (200k Default+Go), `cargo test` |
| **Wave 4** | **11. Batch template materialization along direct branch chains, optimize `sync_written` (`IDC=1`), and elide redundant `memcmp`** | Done (`1195f1fd`) | `engine/dbt`, `engine/dbt-opt`, `engine`, `kernel/mmu` | `WARM_STARTUP`, `COLD_STARTUP` (warm `.dbt`), all template-imported large binaries | Headless Firefox A/B (`WARM_FRESH` 6x mean 1,909 -> 1,842 ms [-66 ms / -3.5%], median 1,911 -> 1,838 ms [-72 ms], `exits_chain` -46.9%, `sync_written` 91 -> 48 ms [-47.3%], `memcmp` 33 -> 0 ms, `find_live_block` 14 -> 0 ms, `VmRSS` -46.3 MiB, `RssFile` -41.7 MiB; `COLD` warm-`.dbt` mean 2,395 -> 2,369 ms), `appine-bench` (1.40x), `lockstep` (200k Default+Go), `cargo test` |
| **Wave 5a** | **12. Tag mapped `.dbt` slots, single-shard batch stage, filter/defer trace trampolines, and pre-size large translation tables** | Done (`4d14fc94`) | `engine/dbt`, `engine/dbt-opt`, `kernel/dbt-cache` | `WARM_STARTUP`, `COLD_STARTUP` (warm `.dbt`), `SCROLL`, all large template-imported binaries | Headless Firefox alternating A/B (`WARM` 6x median 1,535 -> 1,486 ms [-49 ms / -3.2%], `window` 1,208 -> 1,154 ms [-54 ms / -4.5%], 6/6 non-overlapping wins; 3x 4 MiB-cap `ready` -43 ms, `RssAnon` flat, `VmRSS` -26.5 MiB; `COLD` mean -39 ms; `SCROLL` 59.7 fps `j33=0`), `appine-bench` (1.41x), `lockstep` (200k Default+Go), `cargo test --workspace` (67 suites, 1,381 passed, 0 failed) |
| **Wave 5b** | **13. Fold in-block forward conditional/`if-else` `B`/dead-terminator guards and continue straight-line blocks across 4 KiB page boundaries** | Done (`828bfe94`) | `engine/dbt`, `engine/dbt-opt` | `FULL_ANIM` (SWGL `Renderer`), `WARM_STARTUP`, code-cache footprint & flush avoidance across large binaries | Headless Firefox alternating A/B vs. `4d14fc94` (`WARM` 5x median `ready` 1,511 -> 1,441 ms [-70 ms / -4.6%, settled -68 ms], `window` 1,206 -> 1,150 ms [-56 ms / -4.6%], 5/5 wins, `flushes` 4/5 -> 0/5, `VmRSS` -30 MiB, `exits_chain` -20.3%; `INTERACTIVE` `ready` -57 ms, `FULL_ANIM_1` 22.2 -> 24.6 fps [+10.8%], `FULL_ANIM_2` 24.2 -> 27.0 fps [+11.6%, `p50` 38.8 -> 34.2 ms, `j50` -47%], `SMALL_ANIM`/`SCROLL` 59.3/59.7 fps parity), `appine-bench` (1.42x), `lockstep` (200k Default+Go, 0 mismatches), `cargo clippy --workspace --all-targets -- -D warnings`, macOS `cargo check`, `cargo test --workspace` |
| **Wave 6** | **14. Skip O(N) `dbt_flushed_invalidate_range_locked` scans on disjoint/JIT invalidations** | Done (`8de989ff`) | `engine/dbt` | `FULL_ANIM` & interactive p99/max frame stalls (~400 ms freeze), JS/JIT-heavy pages post-capacity-flush | Headless Firefox alternating A/B vs. `828bfe94` (`FULL_ANIM` max **392.3–425.0 ms -> 53.4–67.4 ms** [-86–87%, 0/14 stalls vs. 6/6 baseline freezes], `FULL_ANIM_2` **24.0–24.8 -> 26.9–27.3 fps**, `SMALL_ANIM`/`SCROLL` **60.0–60.2 fps** `j33=0`; unbiased `perf` `dbt_flushed_invalidate_range_locked` **1.89%/9.38% -> 0.00% [0 samples]**), `appine-bench` (1.41x), `lockstep` (200k Default+Go, 0 mismatches), `cargo clippy --workspace --all-targets -- -D warnings`, macOS `cargo check`, `cargo test --workspace` (68 suites, 1,386 passed, 0 failed) |
| **Wave 7** | **15. General Tier 1 codegen: `GROUP_MAX=128` + 3-reg group cache, unshifted/rotated fast loops, and immutable `.rodata` constant folding** | Done (`80b4f0bd`) | `engine/dbt`, `engine/dbt-opt`, `kernel/mmu` | `FULL_ANIM` (SWGL `Renderer`), `.dbt` code-cache density, general compute & shared-library workloads | Headless Firefox alternating A/B vs. frozen `8de989ff` (`FULL_ANIM` 12-win mean **28.21 -> 29.02 fps** [+0.82 fps / +2.9%, med **29.20**, peak **29.5**, **12/12 wins**, ~85.6% native SWGL], `WARM` `ready` **1,437.5 -> 1,435.4 ms**, `dbt-cache` **272 -> 253 MiB** [-7.0%], `dbt_groups[]` **4.81% -> 0.70%**, `9,882` `ro_folded` blocks), `appine-bench` (1.41x), `lockstep` (200k Default+Go, 0 mismatches), `cargo clippy --workspace --all-targets -- -D warnings`, macOS `cargo check`, `cargo test --workspace` (1,390 passed, 0 failed excl. pre-existing Tier 0 virtiofs `store_relatime` flake) |
| **Wave 8** | **16. Startup-tagged priority merge and lock-free-staged background prewarming of large mapped `.dbt` images (Route 1)** | Done (`809b9d41`) | `engine/dbt`, `engine/dbt-opt`, `kernel/dbt-cache` | `WARM_STARTUP`, multi-process large-binary startup (`libxul.so`) | Headless Firefox alternating A/B vs. frozen `80b4f0bd` (`WARM` 6x med `ready` **1,435.7 -> 1,268.7 ms** [-167.0 ms / -11.6%, best **1,234.4 ms**, **6/6 wins**], `window` **1,141.6 -> 1,035.3 ms** [-106.4 ms / -9.3%], `blocks` **-74.0%**, `exits_chain` **-52.3%**, `0/6` flushes, `RssAnon` `+7.7 MiB`, `POST_TRIM` `38.9 MiB`; `INTERACTIVE` `FULL_ANIM` **28.5–28.8 fps**, `SMALL_ANIM`/`SCROLL` **60 fps**; unbiased `perf` Parent mat/sync/dispatch **202 -> 44 ms** [-78.2%], `file:// Content` **70 -> 16 ms** [-77.1%]), `appine-bench` (**1.39x**), `lockstep` (200k Default+Go, 0 mismatches), `cargo clippy --workspace --all-targets -- -D warnings`, macOS `cargo check`, `cargo test --workspace` |
| **Wave 9** | **17. Direction A: General Tier 1 codegen (`MAX_BLOCK_INSNS=1023` / `GROUP_MAX=256`, FP-to-FP `dbt_fp_loaded` elision, same-file immutable leaf `BL` inlining, fault-precise dead `ADRP` elision)** | Done (`1e4bc467`) | `engine/dbt`, `engine/dbt-opt` | `FULL_ANIM` JIT CPU efficiency, `.dbt` cache density, `WARM_STARTUP` | Headless Firefox alternating A/B vs. frozen `809b9d41` (`dbt-cache` **273 -> 253 MiB** [-20 MiB / -7.3%], `WARM` 10-run med `ready` **1,283.5 -> 1,275.8 ms** [-7.7 ms], `window` **1,042.8 -> 1,036.3 ms** [-6.5 ms], `0/10` flushes; `FULL_ANIM` `full_only` 10-win med **28.40 -> 28.50 fps** [7/10 wins], `interactive` 4-win mean **27.85 -> 28.68 fps** [+0.83 fps, 4/4 wins]; `SMALL_ANIM`/`SCROLL` **60 fps** parity; unbiased `perf` JIT CPU **-5.4%** [`13,756 -> 13,013`], `dbt_ungroup` **0** samples; mapped Renderer **-4.1%**/frame, `2_fp_loaded` **-65%**, `#1`+callers **-10.9%**), `appine-bench` (**1.42x**), `lockstep` (200k Default+Go, 0 mismatches), `cargo clippy --workspace --all-targets -- -D warnings`, macOS `cargo check`, `cargo test --workspace` (1,359 passed, 0 failed excl. pre-existing Tier 0 virtiofs `store_relatime` flake) |
| **Next (Direction B)** | **18. Hardware-accelerated compositing (`zwp_linux_dmabuf_v1` / Venus GPU) or Tier 2** | Planned | `wayland`, `kernel/files`, `android/native`, `android/gpu` | Breaking `FULL_ANIM` past SWGL's 30 fps VSync shelf to 60 fps | Physical Android Adreno/Mali + `DisplayTest` + headless Firefox harness |
