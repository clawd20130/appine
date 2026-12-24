# Knowledge loop (knowledge-loop) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: knowledge-loop"`
>
> Last distilled: 2026-12-24 (HEAD = d6abf024)

## Active

### D1: Changes are recorded in commits and module maps; `docs/rounds/` is frozen after round 208
- **What**: Each change is recorded in its commit (Decision blocks; measurements, survey results and testing in the body) and in the module maps, with deferred work and unfixed problems in a map's "Confirmed bugs / technical debt" or "Open questions" and pitfalls in its "Invariants and gotchas"; the old rounds get no new rounds, index rows or "→", an old deferred item moves into its map only when it comes up again, `docs/milestones.md` keeps the cross-change reference, and work with no diff gets a short doc only when worth keeping.
- **Why**: Each change was written down three times (a round, a Decision block, a map refresh), and the round was the only copy that went stale and needed "→" marks added back into old files.
- **Tradeoffs**: The records are in English instead of Chinese; commit bodies cannot be amended, so the maps carry the live state; a change spanning many commits has no single narrative; open items in old rounds that were never moved can be forgotten.
- **Watch out**: Every Decision block created by commit-context must carry MODULE, WHY, ALTERNATIVES, CHOSEN, TRADEOFFS and RISKS, with SUPERSEDES for replacements; old deferred items are found only by grepping; map debt sections grow if done entries are not removed.
- **Source**: 511866b (known flaky tests applied in 093cb96); 36083476; 82dba168; d053be24; 39e55b4b

### D2: Distills turn migration scopes and implicit supersessions into entries by recorded judgment
- **What**: Each migration commit's module-scope Decision becomes one scope entry, a block replacing part of an entry is merged into the chain's latest entry, supersessions without a SUPERSEDES line or recorded under another module are listed under Superseded and flagged at review, hand-seeded entries naming removed code get minimal edits with the new hashes in Source, and "Last distilled" says which entries were seeded by hand; a fix spanning modules gets one entry per module that refer to each other, blocks sharing one approach form one cluster entry, entries a later block refines are edited with its hash added to Source, scope entries' Watch out names only bugs still open in the map, and a revert without a Decision and replaced parts of entries or clusters become Superseded lines; distills read develop only, a block that only changes a map's bug records is folded into the scope entry's Watch out and Source, and a commit recording a deviation joins the cluster of the commit that fixes it; a snapshot past about 30 full entries gets a constraint index of one-line bullets whose full text a named commit holds, while entries edited or added in a batch stay in full, an indexed entry a batch edits moves back to full detail and leaves its pinned range, and entries found stale outside the batch are corrected against the code and maps before writing; a block covering several topics is split by topic into the entries it extends, a module split out of another gets a snapshot whose D1 is its scope entry and whose preamble lists the parent's IDs, and earlier distills updated child maps' See lines, a historical practice prohibited by the current snapshot-only skill.
- **Why**: Five snapshots had Decision blocks committed after their hand seeding and knowledge-loop had none, distilling from commits for the first time raised cases the snapshots had no rule for, and the first distill of every module added cross-module fixes, test-only blocks and refinements of existing entries; the fourth distill (89 blocks from 44 commits) met commits only on explore/hybrid, map-only bug records and recording commits followed by their fixes, and the fifth (130 blocks from 51 commits) edited indexed entries and found 12 stale entries outside the batch, and the sixth (41 blocks from 25 commits) created snapshots for 14 modules split out that day and met blocks covering several topics.
- **Tradeoffs**: Scope entries repeat part of `MODULES.md`, one-sentence fields and cluster entries drop details that stay in the source commits, a cross-module fix is spread over several snapshots, implicit and cross-module supersessions rest on judgment rather than SUPERSEDES lines, the explore/hybrid commits' Decisions are in no snapshot, and earlier See-line edits changed maps outside map-module; current distills report those follow-ups without editing maps.
- **Watch out**: Edited hand-seeded entries keep their IDs, which later distills must preserve, and possible merges left separate (android/setup D13 and D5, kernel/netns D10 and D4) may want merging later, as may android/terminal D22 into D18, D14 with D15 and android/setup D15 into D12, and the further pairs c87fd21 left separate; the 2026-11-08 distill gave kernel/vfs, kernel/mm, kernel/process, android/terminal and harness constraint indexes, and the first 2026-11-10 distill (c87fd21) indexed kernel/procfs and a second kernel/process batch, both pinned to 260512d; the c1a37da distill (5d18308) indexed a second android/terminal batch pinned to c1a37da, the 2026-11-12 distill (67d40c70) a third kernel/process batch pinned to 0553229, and kernel/signal and kernel/net, at 27 full entries each, are next; the c1a37da distill's implicit supersessions (android/service D5, android/terminal D36, D40, D47 and D50) rest on judgment, and the children's lists of inherited IDs must follow later distills of their parents.
- **Source**: 8349911, 4b0adb9, e868881, bfb1e44, 260512d, a536142, c87fd21, 599804a, 5d18308; 67d40c70; 20137e4c; d053be24; 39e55b4b

### D3: A map's Maintained line is one sentence
- **What**: A map's Maintained line names in one sentence the areas changed since its full mapping, the latest change last, and says what the full mapping predates; map-module asks for this on every targeted refresh, while full refreshes reset the Verified baseline and drop Maintained after fresh source research and independent claim verification for maps at or near the ~50% post-baseline added-lines drift threshold.
- **Why**: The terminal map's line had grown to 2626 characters over 22 targeted refreshes, a changelog repeating commit subjects and naming features later removed, and heavily drifted baselines need periodic full re-verification against current source.
- **Tradeoffs**: Maps no longer list every targeted refresh (git log holds them), and source-only full refreshes still leave device-dependent behavior and exhaustive runtime event ordering to runtime checks.
- **Watch out**: None outstanding for the Maintained-line format (every map now uses the current wording), while implementation bugs surfaced during full refreshes stay recorded in each map until fixed in follow-up commits.
- **Source**: a75981b (applied to the service map in c2f4912 and to five more maps in 3f3db11), f7f79a2a, 48f338d6, 1dbca89e, 21e3ac71, e82eaa8d, f89d75eb

### D4: Files with no module are registered when found
- **What**: A kernel file without a module gets a registry line in the module that owns its behaviour (`syscall/posix_timer.rs`, `syscall/mod.rs`, `bug.rs` and `syscall/misc.rs` outside kernel/signal's handlers in kernel/process, `errno.rs` and `debug.rs` in kernel/signal, native AIO in kernel/vfs (since kernel/aio), `oom.rs` (since kernel/oom) and `uaccess.rs` in kernel/mm, SysV IPC and message queues in a new kernel/ipc), its module doc comment names that map, maps written before later splits are repointed at the current owners, and missing files, tests, exported/shared-file symbols (`MEMOP_*`, `cachestat`, sysctl/sysfs tables) and upstream version references (`kernel/fuse` Linux 6.12) are registered as found.
- **Why**: `MODULES.md` named a `posix_timer.rs` that never existed, about 2300 lines of IPC plus AIO, the OOM killer and the dispatcher's, bug handling's, errno's and debug log's files resolved to no module, so their behaviour and defects were recorded nowhere, and the registry, maps and doc comments named different owners for some.
- **Tradeoffs**: Message queues and cgroup memory enforcement are spread over several maps, and `syscall/misc.rs`'s owner is a default whose membarrier, umask and capability and seccomp prctls other maps describe.
- **Watch out**: A new kernel file, test or shared-file symbol needs a registry line or no map covers it, owners split inside one file (`syscall/misc.rs`, `syscall/mod.rs`, `vfs/mod.rs`, `syscall/mount.rs`, `pseudo.rs`) exist only in the registry's wording, and upstream version references must stay aligned with implemented targets.
- **Source**: 4140c75, 3f3db11, d2b1dc3 (owners since moved by cc160c1 and 44a21b7; corrected in 5d18308), 21e3ac71, aefa542d, e82eaa8d, f89d75eb

### D5: Survey conclusions without a diff go into one doc that points at the maps
- **What**: The two Starnix surveys live in one English `docs/starnix.md` whose ranked ideas point at the deviations recorded in the maps, with a "Taken so far" table updated with the fixing commits and no milestones index row, since rounds are frozen. The differential selection links from the survey overview, with port order and repeated measurements recorded in milestones.
- **Why**: The first survey's conclusions lived only outside the repository, and the second survey's ideas had no code change to carry them.
- **Tradeoffs**: The ranked ideas and run counts are a snapshot at 8dc166b, and ideas that become work must move into maps or commits.
- **Watch out**: The doc and the maps drift unless "Taken so far" is updated each time an idea is taken, and that update relies on exact matches of map lines.
- **Source**: 612d238, 2d78930, 231480cb

### D6: Prose names the system Appine; the frozen rounds keep the lowercase name
- **What**: Every sentence or title naming the system in `docs/design`, `docs/milestones.md`, `docs/starnix.md`, `android/README.md`, the maps, the decisions, source comments, crate descriptions and `appine-run`'s help says Appine, identifiers and labels stay lowercase (harness D23), and `docs/rounds` stays as written.
- **Why**: The app had been renamed Appine with developer docs and comments left for a separate pass, so the README said Appine while the design doc, maps and decisions still said appine.
- **Tradeoffs**: The frozen rounds and old commit messages keep the lowercase name, so a search for the product name has to be case-insensitive.
- **Watch out**: New prose, maps and Decision blocks must say Appine, and a distill copying old commit text into `.agents/decisions` can bring the lowercase name back.
- **Source**: 248d79f

### D7: Maps that outgrow one Read are split along subsystems with files of their own
- **What**: Oversized maps are split along clean file or contiguous-section boundaries—or condensed in place when a file is already heavily partitioned (`android/vtcore`) or candidate sections frequently change together (`android/setup`, `kernel/mm`, `kernel/net`, `kernel/vfs`, `kernel/store`, `kernel/mount`, `kernel/fuse`)—to stay below 80% of the 46,080 B single-read budget (adding `android/settings`, `android/reports`, `engine/dbt`, `engine/dbt-cache`, `engine/dbt-opt`, `engine/mmu`, `kernel/bug`, `kernel/cow`, `kernel/hostmem`, `kernel/dbt-cache`, `kernel/store-host`, `android/vtgestures` [registered in `02dfe2ec` without a `knowledge-loop` tag], `kernel/rawicmp`, `kernel/route`, `kernel/sysctl` and `kernel/sysfs`, plus coordinated full-refresh and hygiene passes in `5980ca1d`, `f4140be4` [26 maps, 321 claims], `2cc697a8` [24 maps, 307 claims], `557fe239` [15 maps, 221 claims, bringing all four watchlist maps below 58% and compacting `.agents/MODULES.md` to 44,864 B / 97.4%], `990e92b8` [12 full refreshes / 184 claims compacting legacy multi-line maps to single-line bullets, 1 targeted sync on `kernel/files`, and 2 `Maintained` shortenings with no new splits], and `b364ef16` [targeted syncs on `kernel/inotify` and `kernel/procfs` only, deferring low-drift older maps and watch-band splits], leaving 0/76 maps over 80%, 0 remaining split-only baselines, and stale `(not yet created)` notes cleared), while pre-split decisions keep their parent tags and live in the parent snapshot referenced by ID on child `See` lines and snapshot preambles. The fileio split leaves historical IDs with the parent, while registry boundaries and limitations follow the implemented owners.
- **Why**: Maps near or past 46,080 B truncate on a single read (especially with line numbers), splitting tightly coupled sections makes routine changes span several maps, and moving pre-split decisions into child snapshots would not survive the next parent distill.
- **Tradeoffs**: The registry has grown to 76 structural modules (plus `knowledge-loop`), boundaries run inside shared files (`vfs/mod.rs`, `syscall/fs.rs`, `syscall/mount.rs`, `syscall/proc.rs`, `syscall/misc.rs`, `syscall/fast.rs`, `syscall/mod.rs`, `syscall/net.rs`, `kernel.rs`, `machine.rs`, `mm.rs`, `pseudo.rs`, `cpu.c`, `interp.c`, `internal.h`, `engine.h`, `dbt_internal.h`, `core/engine/src/lib.rs`, `VtView.kt`, `vt.c`), cross-boundary edits consult multiple maps and parent/child snapshots, and in-place condensation or tighter prose density can consume post-verification drift margin while `.agents/MODULES.md` (compacted to 44,864 B in `557fe239`) retains only 1,192 B of headroom before crossing 46,080 B again (deferring high-co-change splits such as `android/setup`, `engine/dbt-cache`, and `kernel/unix` → `kernel/display`, leaving 7 older multi-line maps in legacy layout and 6 maps in the 70%–75% watch band).
- **Watch out**: Inherited decision ID lists on child `See` lines and cross-module pointers need coordinated updates during future distills and refreshes, edits crossing `engine/dbt`↔`engine/dbt-cache` or `kernel/mmu`↔`engine/mmu` must read both maps, maps in the 70%–75% watch band (notably `engine/dbt` at 74.6%, `engine/dbt-cache` at 74.5%, and `kernel/store`, where future DBT growth could cross 80% and trigger a split) and `.agents/MODULES.md`'s 1,192 B remaining headroom (compact the registry before any future split or new module) need monitoring on future refreshes, and source bugs/debt confirmed in `f4140be4`, `2cc697a8`, and `990e92b8` (`wayland`, `engine/dbt`, `android/{native,service,vtcore}`, `kernel/{cgroup,fuse,mount,net,oom,pipe,poll,process,store,sysctl,tty,vfs}`; `engine`'s `hwcap2::ECV` was fixed in `31d9e0b2`) remain tracked in their maps until fixed.
- **Source**: c008749, d2b1dc3, b320f8e; 5d18308 (made the general rule); 67d40c70 (netlink split); ce193253 (open-file split); 20137e4c; 81f60bef; 9c6c51a7; 9015b244, cf029f9a, 8a17e4a9; d053be24; 60790c14; 39e55b4b; e4d7bbe5; 610d623f; e0719858, 4fcd3e13, 68b70897, f495f2cc, 21e3ac71, e82eaa8d, f89d75eb, 5980ca1d, f4140be4, 2cc697a8, 557fe239, 990e92b8, b364ef16

### D8: Agent guidance and module knowledge use shared repository paths

- **What**: AGENTS.md and `.agents/MODULES.md`, maps and decisions replace agent-specific entry points, with `docs/development.md` as the development entry point (D18) and skills/templates using the same paths, while pinned Git paths, frozen rounds and ~/.codex session storage remain intact.
- **Why**: Repository knowledge needs to work across agents without Claude- or Codex-specific storage assumptions.
- **Tradeoffs**: Tools must honor explicit repository paths even when their defaults name .claude or .codex.
- **Watch out**: Keep historical Git paths and frozen records intact when updating live links, keep new components registered and mapped (including the website and its Android policy link), and check imported skills for obsolete project .codex paths.
- **Source**: 36083476; 20137e4c; 20177d4d; bd580227, 8e211142, c7309c0c, 165b5f99; d053be24; 39e55b4b; 5b213f09

### D9: Shared skills use neutral interfaces and explicit commit authorization

- **What**: Knowledge skills omit token/cost accounting, manage only root AGENTS.md, describe editing and delegation by role, require independent multi-agent full mapping, keep distill-module explicitly invoked and let ordinary commit requests authorize commit-context.
- **Why**: Shared workflows should work across agents without host-specific syntax or coupling selection to permission.
- **Tradeoffs**: Other instruction entry points require manual integration, hosts without subagents cannot complete full mapping, and unavailable map-module leaves maps reported stale.
- **Watch out**: Skill selection alone never authorizes a commit; OpenAI metadata and cross-skill dependencies remain, and reviewing or editing a skill grants no commit permission.
- **Source**: 83a79ec0, fee21cbd, 82dba168, 5aa15a10; d053be24; 39e55b4b

### D10: The reasoning skill retains guidance without its optional evaluation bundle

- **What**: fable-mind keeps its instructions, references and metadata while the optional evaluation definitions, fixtures and grader are removed.
- **Why**: The user wanted the reasoning guidance without maintaining evaluation projects.
- **Tradeoffs**: Future evaluation runs require restoring the bundle from Git.
- **Watch out**: The removed tools are unavailable in the working tree; remaining skill files have no references to them.
- **Source**: 51cc5778; d053be24; 39e55b4b

### D11: Retired performance surveys remain recoverable with their measurement conditions

- **What**: Recover the Tier 0 tables with `git show 7bc780ca:docs/tier0-performance-survey.md` and Tier 1 tables with `git show 8bc0e63b:docs/tier1-fallback.md`, and read the definitions of translation fallbacks and interpreter exits beside --stats in the profiling instructions.
- **Why**: The surveyed implementation changes and their measurements are already recorded in Git.
- **Tradeoffs**: Per-workload comparisons require opening the historical survey files.
- **Watch out**: Use the original compiler, workload and run conditions when comparing measurements.
- **Source**: 426949bb

### D12: Mobile GPU design evidence and hardware acceptance criteria live in `docs/mobile-gpu.md`

- **What**: Record the candidate Venus architecture, distribution package evidence, hardware validation plan and device survey results in standalone English `docs/mobile-gpu.md`.
- **Why**: Implementation and cross-device GPU evaluation need package evidence and acceptance criteria preserved together in the repository rather than chat.
- **Tradeoffs**: Package and source references describe the specific versions examined.
- **Watch out**: Android driver memory mapping and vendor shader defects can limit device coverage and must stay tied to tested hardware.
- **Source**: ab1c4a7e

### D13: Mobile GPU sources belong to existing module owners rather than a dedicated GPU module

- **What**: Assign mobile GPU implementation, build and test sources across the existing kernel, Android and harness modules in `.agents/MODULES.md` and record measured hardware limits in their maps.
- **Why**: GPU support integrates into boot, open files, mm, poll, procfs, vfs, native, build, tests and harness rather than forming an isolated subsystem.
- **Tradeoffs**: Changing the device contract can touch several module maps.
- **Watch out**: Hardware capability claims in maps must track only the devices actually tested.
- **Source**: 87c7d9db

### D14: Port mappings and listening addresses are documented in their owning maps

- **What**: Trace port mappings and clipboard actions through the owning maps, with `android/service` owning `LanAddresses.kt` for both the port dialog and listening notifications.
- **Why**: Both consumers select a phone LAN address, while the kernel, host API, JNI, service and UI each own a different part of the flow.
- **Tradeoffs**: Changes to port ordering, empty results or clipboard routing can require updates across several maps.
- **Watch out**: The dialog shows the phone's address, while a notification also accounts for the listener's bind address and family when reporting its endpoint.
- **Source**: 118e3d96, 46f3f5e5, 09abc97f

### D15: The Linux 6.12 upgrade plan records landed work and verification evidence

- **What**: Update `docs/linux-6.12-upgrade-plan.md` in place at each milestone with landed commits, verified results, remaining work within the Linux 6.12 scope, and rebased commit-hash resyncs that preserve original hosted CI run SHAs.
- **Why**: Probes on arm64 Linux 6.12.115 changed module priorities, and Gate ② results established which fixes passed together.
- **Tradeoffs**: Each milestone or branch rebase requires a documentation pass, and earlier versions of the plan remain available in Git.
- **Watch out**: Tie results to the tested commit and host configuration, recheck source references and reopen unverified hosted CI gates as fixes land or branches rebase, and keep interfaces introduced in Linux 6.13 or later outside the plan.
- **Source**: 8b7753cf, b92083b1, 6db5a362, 0e246e11, b3086752, e07b6d75

### D16: Guest system backup export and import design lives in `docs/system-backup.md`

- **What**: Record the pre-implementation cross-module design for guest rootfs backup export and import—including agreed decisions, module responsibilities across `kernel/store`, Android modules, and optional `harness/cli`, failure modes, verification plan, and implementation order—in standalone English `docs/system-backup.md`.
- **Why**: Cross-module backup and restore work needs one shared repository reference before code changes begin rather than leaving agreed design details in chat or scattered across unimplemented maps.
- **Tradeoffs**: Adds a pre-implementation document that must stay synchronized with or be superseded by module maps once implementation lands.
- **Watch out**: Keep `docs/system-backup.md` and `.agents/maps/` aligned if implementation changes JNI signatures, validation checks, or service states.
- **Source**: 3fb5db01

### D17: Guest audio architecture and cross-module invariants live in `docs/audio.md`

- **What**: Capture the agreed cross-module audio architecture, end-to-end dataflow, module responsibilities (`kernel/files`, `kernel/vfs`, `kernel/mm`, `kernel/hostmem`, `kernel/poll`, `kernel/procfs`, `kernel/sysfs`, `android/native`, `android/service`), real-time and BKL invariants, verification plan, and future extensions in standalone `docs/audio.md`.
- **Why**: Kernel, Android, and verification work need one shared repository reference for virtual ALSA and AAudio design before and during implementation.
- **Tradeoffs**: Adds a pre-implementation design doc that must stay synchronized with or defer to owning module maps as implementation evolves.
- **Watch out**: Keep `docs/audio.md` and `.agents/maps/` aligned if ALSA ioctl coverage, ring-buffer semantics, or AAudio recovery details change.
- **Source**: 25e4f855

### D18: Development workflows live in `docs/development.md` and exact Android toolchain pins in `android/README.md`

- **What**: Extract contributor build and test workflows from `README.md` into task-organized `docs/development.md`, condense `README.md` into a six-item Development link hub, designate `android/README.md` as the single source of truth for exact Android SDK/NDK/CMake/Zig versions, and repoint `AGENTS.md` to `docs/development.md`.
- **Why**: Fast-changing contributor commands and toolchain pins needed separation from the user-facing `README.md` without duplicating Android version numbers.
- **Tradeoffs**: Contributors follow one extra link from `README.md` to reach commands, and `docs/development.md` must stay synchronized with harness scripts and CLI flags.
- **Watch out**: Update `docs/development.md` and `android/README.md` alongside harness script, CLI, and Android toolchain changes to prevent documentation drift.
- **Source**: 1fdbfd72

### D19: Guest GUI design lives in `docs/gui.md` with `kernel/unix` display traits plus new `wayland` and `android/display` modules

- **What**: Maintain the phased GUI architecture, verification evidence, and Alpine/Debian setup guidance in `docs/gui.md`, place `display.rs` and `syscall/display_tests.rs` under `kernel/unix` and `hosts/android/src/display.rs` under `android/native` in `.agents/MODULES.md`, and establish independently verified full maps for `wayland` and `android/display` alongside targeted refreshes of affected maps.
- **Why**: Multi-phase Wayland GUI work across kernel, compositor, and Android needed one source-verified plan, clean module boundaries without a tiny `kernel/display` module, and full maps once the new crates stabilized.
- **Tradeoffs**: `wayland` and `android/display` require ongoing targeted map refreshes and later decision distillation while `docs/gui.md` remains synchronized with landed capabilities.
- **Watch out**: Track remaining deferred items (`buffer_transform`, `wl_surface.offset`, reactive popups) in `.agents/maps/wayland.md` and `.agents/maps/android/display.md` and keep targeted-refresh drift budgets in view.
- **Source**: 1a1f2fc6, 7ed6797e, 9de424ff, 23a6ba8d, d61dc77c

### D20: Firefox Wayland performance baselines, unbiased profiles, and Pareto roadmap live in `docs/firefox-gui-perf.md`

- **What**: Keep the longitudinal Firefox Wayland benchmarks, unbiased startup and `FULL_ANIM` `perf` profiles, ruled-out hypotheses, and Waves 1–7 Pareto roadmap in standalone `docs/firefox-gui-perf.md`, while tracking confirmed source bugs (such as `#14` `dbt_flushed_invalidate_range_locked`) in the owning module map's `Confirmed bugs / technical debt` section until fixed.
- **Why**: Multi-wave kernel, DBT, and compositor optimizations need one searchable, source-verified measurement baseline and hypothesis ledger rather than scattered docs or chat notes.
- **Tradeoffs**: Appending every wave's Executive Summary column and profile lengthens `docs/firefox-gui-perf.md` and mixes historical wave baselines with active roadmap candidates.
- **Watch out**: Keep A/B startup runs on VM-local ext4 rather than virtiofs, treat unmeasured Wave 8 candidates as hypotheses until controlled alternating A/B runs confirm them, and remove confirmed bugs from both `docs/firefox-gui-perf.md` and module maps when fixed.
- **Source**: bc9ae043, 69d91ac6, ecf685fc, abb750b8, 7348d722, 5921ac67

### D21: Tier 1 DBT empty-`.dbt` cold-translation profiles and wave results live in `docs/dbt-cold-translation-perf.md`

- **What**: Maintain empty-`.dbt` vs. warm-`.dbt` profiling baselines, `libxul.so.dbt` structural simulations, Wave 1–4 Pareto roadmaps, and follow-up wave A/B results and `perf` symbol deltas (starting with Wave 1 `a8cbed52`) in standalone English `docs/dbt-cold-translation-perf.md`, keeping `docs/firefox-gui-perf.md` focused on Firefox GUI, warm, and interactive rounds.
- **Why**: Empty-`.dbt` cold-translation planning and per-wave post-change hotspot deltas need one dedicated reference document so later waves build on measured hotspots and avoid revisiting ruled-out sub-variants.
- **Tradeoffs**: Splits empty-`.dbt` cold-translation planning and wave updates from `docs/firefox-gui-perf.md` and code commits, requiring cross-references and follow-up doc syncs.
- **Watch out**: Treat unimplemented wave savings as projections until verified with controlled alternating A/B runs, and update `docs/dbt-cold-translation-perf.md` as subsequent waves land.
- **Source**: b895e1ad, e2b65f51

### D22: Next-generation cross-layer Tier 1 DBT cold-start directions live in `docs/dbt-cold-start-directions.md`

- **What**: Record the post-Wave 4a/4b architectural survey of ten cross-layer Tier 1 DBT cold-start optimization directions (D1–D10), source-verified lifecycle findings, and a four-stage falsifiable validation roadmap in standalone English `docs/dbt-cold-start-directions.md`, keeping `docs/dbt-cold-translation-perf.md` focused on completed Waves 1–4b empirical benchmarks and `perf` profiles.
- **Why**: Future architectural directions beyond single-thread cold-translation tuning needed a dedicated, source-verified repository reference before experimental prototyping began.
- **Tradeoffs**: Separates future architectural candidates (`docs/dbt-cold-start-directions.md`) from completed wave measurements (`docs/dbt-cold-translation-perf.md`), requiring cross-references and map migration as candidates are evaluated or adopted.
- **Watch out**: Projected savings and analytical break-even estimates in `docs/dbt-cold-start-directions.md` remain unmeasured hypotheses until each stage's falsifiable probe and controlled alternating A/B benchmarks run.
- **Source**: 5b33d4ec

### D23: Chromium Wayland performance baselines, profiling, Debian 13 validation, and Alpine P3 status live in `docs/chromium-gui-perf.md`

- **What**: Maintain the Alpine 3.24 Chromium 158 Phase 0 bring-up findings, 107-run Phase 1 baselines and unbiased profiles, Debian 13 `arm64` validation (`glibc 2.41` + GTK3), and Phase 2 P3 Option B status (exporting only `--disable-gpu-sandbox` on Alpine while noting Debian and Google Chrome need no workaround) in standalone English `docs/chromium-gui-perf.md`.
- **Why**: Multi-phase Chromium bring-up, unbiased profiling across Alpine and Debian targets, and completed Phase 2 P3 decisions need one dedicated repository reference parallel to `docs/firefox-gui-perf.md` and `docs/dbt-cold-start-directions.md`.
- **Tradeoffs**: Consolidates survey, Alpine Phase 0–2 results, and Debian 13 validation into one longer document (~843 lines), and Alpine users wanting to eliminate `AUTO_GPU` `llvmpipe` probe overhead must pass `--disable-gpu --disable-gpu-compositing` explicitly.
- **Watch out**: Raw benchmark logs, `.dbt` snapshots, and `perf.data` archives stay outside Git (`/ltp/cr-prof/`, `/ltp/cr-deb-prof/`), Phase 2 projections need ABBA validation and Phase 3 Android/device validation remains pending, Alpine's `--disable-gpu-sandbox` workaround remains tied to `chromium-158`'s seccomp policy, and summary readers should consult §9.4 for Alpine's `+68.6 ms` / `+87.7 MiB` `AUTO_GPU` probe cost.
- **Source**: 1a8a4120, a6f5d3a4, c9b9ab2c, 6152bbcc, 0dec6ca9

### D24: VS Code Wayland audit, Waves 1–3 results, and 256 MiB code-cache stress verdict live in `docs/vscode-gui-perf.md`

- **What**: Maintain the Debian 13 `arm64` VS Code `1.151.1` compatibility audit, Appine-vs.-native benchmarks, root-cause proofs, completed Phase 2 Waves 1–3 outcomes, and 113 s 5-round long-session stress test (§9.7, §10) recording the rationale for keeping the shared 256 MiB `DbtSpace` in standalone English `docs/vscode-gui-perf.md`.
- **Why**: Empirical Electron/VS Code profiling, post-fix validation, and the no-action 256 MiB shared `DbtSpace` capacity-headroom verdict need one dedicated repository reference parallel to `docs/firefox-gui-perf.md` and `docs/chromium-gui-perf.md`.
- **Tradeoffs**: Keeping the shared 256 MiB `DbtSpace` accepts an occasional ~27 ms capacity flush every ~1.5–2 min in heavy multi-isolate V8 sessions to avoid +150–200 MiB extra `RssShmem`/metadata per split space and `engine/dbt-cache` complexity, while keeping another standalone GUI report to maintain under `docs/`.
- **Watch out**: Raw benchmark logs, `.dbt` cache files, `perf.data` archives, and stress-test logs remain outside Git under `/ltp/vs-deb-prof/`, and sustained sessions with many additional heavyweight V8 extensions could shorten the ~83–120 s flush interval and warrant revisiting if interactive hitches appear.
- **Source**: 9dbca8b9, 61dc0202

## Superseded

- ~~`errno.rs`, `uaccess.rs`, `debug.rs`, `bug.rs` and `syscall/mod.rs` have no module (D4's watch-out, 4140c75)~~ → replaced by **D4** in d2b1dc3 (2026-11-10)
- ~~Tool-specific /commit-context usage as the required recording mechanism in D1~~ → replaced by **D1 and D8** in 36083476 (2026-11-13, implicit refinement)
- ~~D1 agent-independent requirement that every commit carry structured Decision fields~~ → replaced by **D1 and D9** in 82dba168 (2026-11-15)
- ~~AGENTS.override.md selection retained in 83a79ec0~~ → replaced by **D9** in fee21cbd (2026-11-15)
- ~~Host-selection wording, fixed explorer/followup_task assumptions and the direct-verification fallback in fee21cbd/36083476~~ → replaced by **D9** in 82dba168 (2026-11-15)
- ~~Explicit-name-only invocation for commit-context in 82dba168~~ → replaced by **D9** in 5aa15a10 (2026-11-15)
- ~~Aiming at ~45 KB per map in D7~~ → refined to below 80% of the 46,080 B single-read budget by **D7** in e4d7bbe5, 610d623f and e0719858 (2026-11-22, implicit refinement)
- ~~Using README.md as the development entry point in AGENTS.md (D8 in part, 36083476)~~ → replaced by **D18** in 1fdbfd72 (2026-12-13)
- ~~Pre-execution Phase 1 risk rankings in `docs/chromium-gui-perf.md` hypothesizing seccomp-BPF fast-path demotions and Mojo IPC BKL contention as primary Chromium bottlenecks (1a8a4120)~~ → replaced by **D23** in c9b9ab2c (2026-12-20)
- ~~Phase 1 P3 recommendation in `docs/chromium-gui-perf.md` to also export `--disable-gpu --disable-gpu-compositing` in `android/app/src/main/assets/profile.sh` (c9b9ab2c)~~ → replaced by **D23** in 0dec6ca9 (2026-12-21)
