# kernel/oom Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/oom.md` for the paired decision history (decisions from before the split are D26, D29, D32, D35 and D44 in `.agents/decisions/kernel/mm.md`).
>
> Verified: 2026-12-17 (full refresh: 14 claims independently verified — 12 confirmed, 1 partial patched, 1 external_unverifiable)
>
> Maintained: 2026-12-25 (targeted verification only since the full mapping; latest change: `Mm::resident_in` `memfd_resident_pages` path and `Mm::{release,reclaim_droppable}` `discard_region_host` / arena unmirroring for `memfd` regions)

## Responsibilities

`kernel/oom` measures guest memory and keeps the single host app process under its memory limit (Linux 6.1 `mm/oom_kill.c` and RSS/pagemap accounting of `fs/proc/task_mmu.c`):

- resident memory, page-table, stack, swap, CoW-sharing, and pagemap measures per address space (procfs `status`, `statm`, `stat`, `smaps`, `smaps_rollup`, `pagemap`; `rusage` peaks; OOM scoring/kill logs) and across address spaces (`Usage`) for child cgroups;
- OOM killer: app-wide and cgroup (`memory.max`, `memory.high`) polling and limit checks, DBT and `MAP_DROPPABLE` reclaim under pressure, victim selection and swap attribution, `SIGKILL` / `memory.oom.group` kills, `memory.events` counters, OOM reaping, and `/proc/<pid>/oom_score`;
- `process_mrelease` and `Mm::release`, reclaiming an exiting address space's private memory before all threads exit;
- periodic teardown of Tier 1 code-cache pages dirtied through the writable W^X view.

Root: `core/kernel/src/oom.rs`; in `core/kernel/src/mm.rs`, the resident-memory, swap, page-table, and pagemap measures (`resident_in`, `cow_shared`, `pagemap`, `stack_bytes`, `resident_pages`, `peak_resident_pages`, `resident_split`, `pgtables_bytes`, `pgtables_pages`, `exact_swap_pages`, `swappable_nonresident_pages`, `Usage`, `RssPlan`, `FileResidency`) and `Mm::{release, reclaim_droppable}`; and `process_mrelease` in `core/kernel/src/syscall/mem.rs`.

Outside the module: VMAs and `shmem_like` (`kernel/mm`); host backing, `FileMaps`, `HostRegion` flags, and `UNMAPPING` (`kernel/hostmem`); CoW extents, loans, and `give_back` (`kernel/cow`); soft-MMU page tables (`engine/mmu`) and population/shootdowns/code ranges (`kernel/mmu`); timer thread and idle stop/resume handshake (`kernel/time`, `kernel/process`); cgroup tree, controller flags, and memory files (`kernel/cgroup`); procfs formatting (`kernel/procfs`); group exit (`kernel/signal`) and kill reports (`kernel/bug`).

## Key types

- `Oom` (`Kernel::oom`) — app-wide limit (`u64::MAX` disables), root `peak: Cell<u64>`, next poll `next: Option<Instant>` (`None` initially, after `recheck()`, or when all tasks sleep), last `victim: Option<(Weak<RefCell<ThreadGroup>>, Instant)>`, timed-out alive `stuck: Vec<Weak<RefCell<ThreadGroup>>>`, and `code_views: Option<Instant>`.
- `Events` (`oom::Events`) — cgroup `memory.events` / `memory.events.local` counters (`high`, `max`, `oom`, `oom_kill`, `oom_group_kill`).
- `SwapContext` (`oom.rs`, private) — per-scoring-pass swap mode: `Exact` (readable `/proc/self/pagemap`), `Zero` (unreadable pagemap and host `VmSwap == 0`), or `Fallback { host_swap_pages, total_cand, candidates }` (unreadable pagemap and host `VmSwap > 0`, caching `swappable_nonresident_pages()` per unique live `*const Mm`).
- `RssPlan` (`mm.rs`, private) — `fixed` 4 KiB pages known without `mincore` (borrowed pages and `FileResidency`-cached pieces) plus sorted host `(addr, len)` `spans` merged across contiguous runs on measurement.
- `FileResidency` (`mm.rs`, private) — process-wide `Mutex<Option<HashMap<FilePiece, (u64, Instant)>>>` cache keyed by `(dev, ino, offset, len)` with 1 s TTL and 4096-entry cap (cleared wholesale when full), accessed via single-lock `FileResidency::with` sessions (`FileResidencySession`).
- `Usage` (`mm.rs`) — cross-address-space resident page accumulator (`fixed`, `spans`, `counted: HashSet<FilePiece>`).
- Constants (`oom.rs`, `mm.rs`): `INTERVAL` (20 ms), `NEAR_INTERVAL` (5 ms above 3/4 of a limit), `MEASURE_SHARE` (20), `VICTIM_TIMEOUT` (1 s), `OOM_SCORE_ADJ_MIN` (-1000), `CODE_VIEW_INTERVAL` (1 s), `RssPlan::SMALL` (256 pages = 1 MiB).

## Public entry points

### Resident, swap, and page-table measures

- `Mm::resident_in(addr, len)` — resident 4 KiB pages in a guest range (`smaps`, `smaps_rollup`, OOM kill log).
- `Mm::cow_shared(addr, end)` — `(shared_pages, pss_bytes)` across CoW-lent and CoW-borrowed pages with `users > 1` (`smaps`, `smaps_rollup`).
- `Mm::pagemap(addr, pages)` — `/proc/<pid>/pagemap` 64-bit entries (`PRESENT`, `FILE`, `EXCLUSIVE`; no swap bit or PFN).
- `Mm::stack_bytes()` — total bytes of `MAP_GROWSDOWN` VMAs (`VmStk`, `vm_layout`).
- `Mm::resident_pages()` — total resident 4 KiB pages via `RssPlan::measure` (`/proc/<pid>/stat`, OOM `score_pages`, `proc_score`).
- `Mm::resident_split()` — `(anon, file, shmem)` resident 4 KiB pages (`/proc/<pid>/status`, `/proc/<pid>/statm`).
- `Mm::peak_resident_pages(fresh)` — peak-RSS sample for `ThreadGroup::sample_rss`, `sample_rss_at_exec`, and `sample_rss_throttled` (`ru_maxrss`, `VmHWM`).
- `Mm::pgtables_bytes()` / `Mm::pgtables_pages()` — allocated soft-MMU page-table size (`VmPTE`, OOM badness/log, `memory.stat` `pagetables`).
- `Mm::exact_swap_pages()` — `Option<u64>` swapped 4 KiB pages from `/proc/self/pagemap` (`VmSwap`, `SwapContext::Exact`).
- `Mm::swappable_nonresident_pages()` — upper-bound private anonymous non-resident candidate pages for `SwapContext::Fallback` and `proc_score`.
- `Usage::add(&Mm)` / `Usage::pages()` — deduplicated resident 4 KiB pages across multiple address spaces (`cgroup::subtree_rss`).

### OOM killer and code-view release

- `oom::check(k, shared)` / `oom::unmap_code_views(k, shared)` — timer-thread checks under BKL returning next deadline (`None` when stopped).
- `oom::out_of_memory(k, (domain, used, limit))` — droppable reclaim, victim selection, `memory.oom.group` kills, and reaping (also called directly when lowering child `memory.max`).
- `oom::handle_memory_high(k, id)` — records `high`, trims app-wide DBT memory, and reclaims subtree droppable pages (also called on direct `memory.high` write).
- `oom::Oom::{measure, reset_peak, recheck}` — grows root peak, resets root peak to current footprint (or 0 on failure), or clears `next` for immediate recheck.
- `oom::default_limit()` / `oom::app_memory()` — half of host physical RAM (`u64::MAX` if unreadable); host `MemoryUsage` (`RssAnon`, `RssShmem - written_code_bytes`, `VmSwap`).
- `oom::proc_score(k, g)` — `/proc/<pid>/oom_score` (`0..=2000`).
- `oom::will_free_mem(k, g)` — shared exiting-process predicate used by OOM reaping and `process_mrelease`.

### Memory release

- `Mm::reclaim_droppable()` — discards backed ranges of written `MAP_DROPPABLE` VMAs in a live `Mm`; returns whether any ranges were discarded.
- `syscall::mem::process_mrelease(cx, pidfd, flags)` — `process_mrelease(2)` syscall handler.
- `Mm::release()` — discards private non-executable, non-reserved pages of a dying `Mm` with VMAs left intact.

## Data flow / lifecycle

### Resident memory, swap, and pagemap accounting

- Residency queries always target host pointers, never guest addresses. `v.host_len()` caps each VMA to its `HostRegion` (`v.len.min(host_available)`), so `mremap`-grown shared anonymous mappings measure only backed pages and `HostRegion::reserved()` yields `host_len() == 0`.
- `Vma::was_written()` gates private anonymous measurements (and `PrivateFile` write checks): on an eager write-probed anonymous VMA (`probe_writes`), it reads `/proc/self/pagemap` (`host_write_observed`: bit 62 swapped, or bit 63 present and bit 56 exclusive) to latch `written` and `has_anon_vma` and clear `probe_writes`; pagemap read failure conservatively returns `true`.
- `Mm::resident_in` (`smaps`, `smaps_rollup`, OOM `log_killed`) skips `v.reserved()`, `v.foreign()` (`[vvar]`), and unwritten private anonymous VMAs. For private anonymous VMAs `> EAGER_MAX` (1 MiB), it scans only `touched_windows(s)` (2 MiB `LEAF_SPAN` runs with present PTEs or CoW entries, merged up to 1 GiB `WINDOW_MAX`), excludes `cow.borrowed` via `cow.own_runs`, and counts `cow.borrowed` separately on owner-host runs via `mincore`. For non-anonymous (`PrivateFile`/`Shared`) VMAs, when `v.region.is_memfd()` it uses `appine_hal::memfd_resident_pages(host, n)` (with `resident_pages` fallback); otherwise for `v.file_id.is_some()` it prefers `appine_hal::touched_pages` (present or swapped pagemap bits, avoiding readahead noise) with `mincore` fallback, bypassing `FileResidency`.
- `Mm::resident_pages` (`rss_plan()` -> `plan(None)`, used by `/proc/<pid>/stat`, `score_pages`, `proc_score`) puts `cow.borrowed_pages` in `fixed`, skips `v.foreign()`, `host_len == 0`, and unwritten private anonymous VMAs, uses `touched_windows(s)` + `own_runs` for private anonymous VMAs `> EAGER_MAX` or containing borrows, caches `FileResidency` for 1 s on unwritten `PrivateFile` and all `Shared` VMAs with `file_id.is_some()` (up to 1 s lag), sorts remaining host spans, and merges host-contiguous spans into single `mincore` calls (`RssPlan::measure`, 64 KiB result chunks).
- `Mm::resident_split` (`/proc/<pid>/status`, `/proc/<pid>/statm`) applies the same per-VMA rules inside a single `FileResidency::with` session (passing `host_len` to `resident_pages`), classifies `anon` (`Cow::borrowed_pages` + written `Anonymous` + whole written `PrivateFile`, unlike Linux's copied-pages count), `file` (unwritten `PrivateFile` + non-`shmem_like` `Shared`), and `shmem` (`shmem_like` `Shared`: `file_id.is_none()`, `shm.is_some()`, or name starting with `/memfd:` or ending with ` (deleted)`), and sorts and merges host-contiguous spans within each bucket via `RssPlan::measure`.
- `Usage` (`cgroup::subtree_rss` for child `memory.current`, `memory.peak`, `memory.stat`, `measure_memory`) deduplicates `Mm`s by `Rc::as_ptr` and calls `mm.plan(Some(&mut counted))`: exact `(dev, ino, offset, v.len)` pieces cached via `FileResidency` count once per piece (different sub-ranges of one file still count separately), borrowed pages emit owner-host spans (`borrowed_host_runs`), and `Usage::pages` unions overlapping host spans before `RssPlan::measure` so shared memory and CoW loans count once per cgroup while host-resident.
- `Mm::peak_resident_pages(fresh)` feeds `ThreadGroup::maxrss_kb`: `fresh == true` returns `plan.fixed` without `mincore`; otherwise `RssPlan::estimate` counts spans totalling `<= 256` pages (1 MiB) as fully resident under the BKL and calls `plan.measure()` above 256. Callers: `sample_rss` at last-thread exit/`process_mrelease`/`oom::reap`, `sample_rss_at_exec` (`fresh = !execed && now <= start_ticks + 1`), and `sample_rss_throttled` on `getrusage` for `RUSAGE_SELF`/`RUSAGE_THREAD` (10 ms throttle; skipped for `RUSAGE_CHILDREN`).
- `Mm::cow_shared` clips guest extents to page starts in `[addr, end)` (`page_up`). `LoanTable::shared_stats` counts host intersections with `users > 1` and sums `pages × (PAGE_SIZE / users)` for `smaps` `Shared_*` and `Pss`, excluding single-borrower orphans.
- `Mm::pagemap` skips `v.reserved()` (still querying `v.foreign()` `[vvar]` via `page_residency` as `PRESENT | FILE`), sets `PRESENT | EXCLUSIVE` on resident `Anonymous` and `PRESENT | FILE` on other resident VMAs, unconditionally sets `PRESENT` (no `EXCLUSIVE`) on `cow.borrowed`, and clears `EXCLUSIVE` on present `cow.lent`; no swap bit or PFN is emitted.
- `Mm::pgtables_bytes` / `pgtables_pages` read `Mmu::table_bytes` / `table_pages` (root, intermediate, active and retired L3 tables; monotonic until `Mmu` drop).
- `Mm::exact_swap_pages` returns `None` if `!appine_hal::pagemap_readable()`, short-circuits to `Some(0)` if `appine_hal::host_swap_bytes() == Some(0)`, and otherwise collects non-reserved, non-foreign written `Anonymous` (`touched_windows` if `> EAGER_MAX`, excluding `cow.borrowed`), written `PrivateFile`, and `shmem_like` `Shared` VMAs plus `borrowed_host_runs`, merges host-contiguous spans, and sums pagemap bit 62 (`appine_hal::swapped_pages`).
- `Mm::swappable_nonresident_pages` computes the fallback swap upper bound: walks written non-reserved non-foreign private anonymous VMAs (`touched_windows` if `> EAGER_MAX`, excluding borrows via `own_runs`), scans present soft-MMU PTEs via `mmu.next_present` while fast-forwarding across contiguous `Vma::present_run` spans, and counts non-resident 4 KiB pages via `mincore` plus non-resident `borrowed_host_runs`. Unmapped, reserved, never-written, file-backed, and `MADV_DONTNEED`-zapped pages are excluded (`Mm::discard_range` zaps soft PTEs and resets `present_run` on non-vDSO private anonymous ranges when pagemap is unreadable).

### App-wide and cgroup pressure

- Guest faults into host memory bypass the kernel layer while all guest processes share one host app process, so `kernel/oom` polls limits to avoid Android LMK killing the whole app.
- `k.oom.limit` is initialized at boot from `MachineOptions.memory_limit`: `None` calls `default_limit()` (half of host RAM, or `u64::MAX` if 0); CLI `--memory-limit none` passes `Some(u64::MAX)`. Guests cannot write root `memory.max` (`EPERM`). Failed initial `footprint()` or a caught panic in `oom::check` permanently sets `k.oom.limit = u64::MAX` while child cgroup limits remain active.
- Root usage (`footprint()`) is host `/proc/self/status` `RssAnon + RssShmem + VmSwap` (or `VmRSS` with 0 shmem on pre-4.5 hosts) minus `appine_engine::written_code_bytes()` from `RssShmem`, covering guest memory, translations, and kernel metadata while excluding host file cache. Child cgroups with the memory controller and numeric `memory.max` or `memory.high` use `cgroup::measure_memory` (`Usage`, updating `mem_peak`).
- `oom::check` runs under BKL per timer-thread wakeup (followed by `cgroup::notify_changes`):
  1. Returns `None` immediately (without `stop_checks`) if `k.oom.limit == u64::MAX` and no child limits exist; returns `Some(next)` if `k.oom.next` is still in the future.
  2. Stops (`k.oom.next = None; return None`) when `shared.stop_checks(|| all_sleeping(k))` succeeds. Tasks set `sleeping = true` (`SeqCst`) in `Cx::wait`, `Cx::unlocked`, and fast-path `sleep`, clear `sleeping = false` (`SeqCst`) immediately on return from wait (in `Relock::drop`, `fast::sleep`, and panic catch blocks), and call `Shared::resume_checks()` at the top of the `task.rs` run loop when `!in_guest`.
  3. Measures root via `measure_root`: notes peak, and if `used > limit`, runs `reclaim_dbt_memory()` (`trim_dbt_pool()` + `unmap_written_code()`) and resamples (falling back to `used` on read failure), then runs `reclaim_over_limit` (droppable reclaim across `ROOT` + resample).
  4. Iterates child `memory.max` limits until `over.is_some()` (root over-limit skips child `memory.max` checks; at most one OOM scope per round), reclaiming droppable pages and resampling on discard, caching `used` for `memory.high`.
  5. Iterates child `memory.high` limits (reusing cached samples). When `UNMAPPING == 0` and `note_memory_high_state` reports a new crossing or growth (`used > mem_high_last`; resets to 0 when `used <= high`), runs `handle_memory_high` (`high += 1`, `reclaim_dbt_memory`, subtree `reclaim_droppable`; never kills).
  6. Schedules `k.oom.next = Some(now + interval.max(now.elapsed() * 20))`, where `interval` is 5 ms above `3/4` of any limit and 20 ms otherwise.
  7. If `over` is `Some((domain, used, limit))`, skips when `UNMAPPING != 0` or `waiting_for_victim(k, now)`; else increments `mem_events.max` (hierarchical) and calls `out_of_memory`.
- Direct cgroup writes (`cgroup::write`): writing child `memory.max` calls `k.oom.recheck()` and if `used > max` invokes `out_of_memory` directly (without incrementing `max` or checking `UNMAPPING`); writing child `memory.high` calls `recheck()` (resetting `mem_high_last = 0` on `max` writes) and if `note_memory_high_state` is true invokes `handle_memory_high`. For both `memory.max` and `memory.high`, `syscall/fs.rs` calls `recheck()` and wakes `shared.timers`.

### Droppable-page reclaim

- `reclaim_droppable` iterates live groups in `domain`, invoking `Mm::reclaim_droppable()` once per distinct available `Mm` (`Rc::as_ptr`).
- `Mm::reclaim_droppable` skips non-droppable, non-anonymous, reserved, foreign, and I/O-write-pinned VMAs, freezes eager write probes (`finish_write_probe`), and skips `!v.was_written()`. It collects `touched_windows(s)` clipped to `host_len()` for VMAs `> EAGER_MAX`, or `(s, end)` if `mmu.next_present(s, end) < end` for smaller VMAs. It unmirrors from any active Direct Arena (`arena_unmirror`), unmaps via `unmap_or_clear_superpages` (unmirroring any widened superpage clear range and expiring page watches), clears `present_run`, pushes executable ranges to `code_ranges`, sets `dirty = true`, calls `sync_except(None)`, and calls `discard_region_host` (whole pages `MADV_DONTNEED`, or `MADV_REMOVE`/`FALLOC_FL_PUNCH_HOLE` for `memfd`, partial ends zeroed; subsequent reads refault zeros).

### Victim selection, `oom_score`, kill, and reap flow

- `out_of_memory` returns early if `waiting_for_victim(k, now)` (`< 1 s` since last `victim` with live threads). Otherwise it runs `reclaim_over_limit`, returns if `used <= limit`, moves any expired live `victim` to `k.oom.stuck`, prunes dead `stuck` entries, and calls `select`.
- `select` / `select_with` scans `k.groups.values()` (ascending `tgid`) in `domain`, skipping `stuck` and ineligible processes (`eligible_mm` `None`: `INIT`, `oom_score_adj == -1000`, zombies without live `k.tasks`, or `vfork` children whose `parent_thread` shares the same `Mm`).
- `badness_with` scores `rss + swap + pgtables_pages + oom_score_adj * (total / 1000)` (`i64`), where `total` in 4 KiB pages is `host_ram.max(limit) / PAGE_SIZE` for `ROOT` and `limit / PAGE_SIZE` for child cgroups, caching `(mem_pages, rss)` per `*const Mm`. Ties (`points >= best`) pick the higher `tgid`. If none is eligible, nothing is killed, logged, or counted.
- `swap_context` builds one pass mode: `Exact` (pagemap readable), `Zero` (unreadable, host `VmSwap == 0`), or `Fallback` (unreadable, `VmSwap > 0`: scans every unique live `Mm` including `-1000` protected ones, giving `cand` if `total_cand <= host_swap_pages`, else `(cand * host_swap_pages) / total_cand`).
- `oom::proc_score` returns `0` if `eligible_mm` is `None`; else computes badness against `total = (ram_and_swap() / PAGE_SIZE).max(1)` scaled to `((1000 + points * 1000 / total) * 2 / 3).max(0)`. When pagemap is unreadable, it skips `fallback_swap_context` if `scaled(host_swap) == scaled(0)` or `scaled(cand.min(host_swap)) == scaled(0)`.
- Kill/reap sequence in `out_of_memory`:
  1. Increments `oom` on `domain` (and ancestors) and sets `k.oom.victim = Some((downgrade, now))`.
  2. If `victim.exiting.is_some()`, calls `reap` and returns without `oom_kill`, logs, or `oom.group` scan.
  3. Otherwise logs to stderr, writes three klog lines (`memory: usage … failcnt …` using `domain`'s hierarchical `mem_events.max`; `oom-kill:constraint=CONSTRAINT_MEMCG,…`; `Memory cgroup out of memory: Killed process …` classifying `(Some(_), _)` VMAs from `resident_in` as `file`), and records `bug::KillReason::OutOfMemory`.
  4. Calls `kill(k, &victim)` (`signal::group_exit` with `SIGKILL` and `oom_kill += 1`).
  5. If `cgroup::oom_group(k, victim.cgroup, domain)` finds a topmost cgroup with `memory.oom.group == "1"` between `victim.cgroup` and `domain`, increments `oom_group_kill` and kills every live member in its subtree with `tgid != INIT && oom_score_adj != -1000` (including `stuck` and `victim` itself, logging `log_killed` and counting `oom_kill` again like Linux `mem_cgroup_scan_tasks`, skipping duplicate `bug::record_kill` for `victim`).
  6. Calls `reap` once per distinct `Mm` across killed groups: verifies `oom::will_free_mem` on every live sharer, samples `sample_rss` on each, and calls `Mm::release()` if `try_borrow_mut()` succeeds.

### `process_mrelease` and `Mm::release`

- `process_mrelease(pidfd, flags)`: `EINVAL` if `flags != 0`; `EBADF` if not `FileKind::Pidfd` (including `/proc/<pid>` dir fds); `ESRCH` if reaped or no live thread; `EINVAL` unless target and all live `Mm` sharers satisfy `syscall::mem::will_free_mem`. Samples `sample_rss` on the target group and all live `Mm` sharers, then calls `m.release()` if `try_borrow_mut()` succeeds (repeated calls succeed).
- `oom::will_free_mem(k, g)` requires `g.core.is_none()`, `g.exiting.is_some()`, and `!g.single_exit || (g.leader_exit.is_none() && g.threads.len() == 1) || any(t.killed)`. `syscall::mem::will_free_mem` also accepts `has_fatal_pending(k, g)` (unkillable pid-ns init excluded; live untraced thread has unblocked pending non-coredumping fatal `DEFAULT` signal).
- `Mm::release` leaves VMAs intact and skips `prot::EXEC` and `reserved()` VMAs:
  1. Remaps `cow.borrowed` in anonymous VMAs via `cow_map_shared` in `leaf_chunks` (per-page retry on error; unremapped pages and `cow.lent` stay in `retained`), then calls `give_back` (one `shootdown()` before returning loans).
  2. For written non-skipped VMAs: `Anonymous` calls `discard_unlent_in` (skips entire VMA if `has_io_write_pins()`, else invalidates page watches and `discard_region_host`); `PrivateFile` with `!v.cow` caps length to `page_up(contents_len()).unwrap_or(v.len).min(v.len)`, runs `discard_whole_host_pages` (non-`memfd` host file) or `discard_region_host` (anonymous or `is_memfd()` copy), and invalidates page watches over the exact discarded range.
  3. Surviving threads read zeros or file contents rather than taking `SIGBUS`.

### Written code-view release

- `oom::unmap_code_views` runs on the timer thread regardless of memory limits (under `bug::catch`). When due (`code_views` `None` or elapsed), if `!idle || code_views.is_some()`, it calls `appine_engine::unmap_written_code()` to drop double-counted writable W^X aliases; if all threads are sleeping and `shared.stop_checks(|| all_sleeping(k))` succeeds, sets `code_views = None` until `resume_checks()`, else schedules `now + 1 s`.

## Dependencies (inbound / outbound)

### Inbound

- `kernel/time` (`machine::timers`): `oom::check`, `oom::unmap_code_views`, followed by `cgroup::notify_changes`.
- `kernel/boot` (`Machine::start`): initializes `k.oom.limit` from `MachineOptions.memory_limit` or `oom::default_limit()`.
- `kernel/process`: `Shared::resume_checks()` in run loop; `ThreadGroup::sample_rss*` calls `Mm::peak_resident_pages` at exit, execve, and `getrusage`.
- `kernel/procfs`: `Mm::{resident_split, resident_pages, resident_in, cow_shared, pagemap, stack_bytes, pgtables_bytes, exact_swap_pages}`, `oom::proc_score`.
- `kernel/cgroup`: `k.oom.{measure, reset_peak, limit, peak, recheck}`, `oom::{app_memory, out_of_memory, handle_memory_high}`, `oom::Events`, `Usage`, `Mm::pgtables_bytes`.
- `kernel/fileio` (`syscall/fs.rs`): `oom.recheck()` and `timers.signal()` on cgroup `memory.max` and `memory.high` writes.
- `kernel/mm` (`syscall/mem.rs`): dispatches `process_mrelease`.

### Outbound

- `kernel/mm`: VMA table, `Vma::{droppable, was_written, present_run, host_len, contents_len, reserved, foreign}`, `finish_write_probe`, `touched_windows`, `shmem_like`, `regions`, `discard_range`.
- `kernel/cow`: `Cow::{lent, borrowed, borrowed_pages}`, `LoanTable::shared_stats`, `Cow::own_runs`, `cow_map_shared`, `give_back`, `discard_unlent_in`.
- `kernel/hostmem`: `HostRegion::{reserved, foreign, is_memfd, has_io_write_pins}`, `UNMAPPING`, `discard_region_host`, `discard_whole_host_pages`.
- `engine/mmu`: `Mmu::{table_bytes, table_pages, next_present, invalidate_page_watches}`.
- `kernel/mmu`: `unmap_or_clear_superpages`, `Mm::{shootdown, sync_except, arena_unmirror}`, executable `code_ranges`.
- `kernel/cgroup`: `ROOT`, `memory_limits`, `memory_high_limits`, `measure_memory`, `note_memory_high_state`, `memory_event`, `oom_group`, `Cgroups::{path, is_within, get}`.
- `kernel/signal`: `signal::group_exit`, `klog::printk`; `kernel/bug`: `bug::record_kill`, `KillReason::OutOfMemory`; `kernel/procfs`: `pseudo::comm_str`.
- `hal` (`appine_hal`): `memory_usage`, `host_swap_bytes`, `memory_info`, `ram_and_swap`, `resident_pages`, `memfd_resident_pages`, `page_residency`, `touched_pages`, `swapped_pages`, `pagemap_readable`, `page_size`.
- `engine/dbt` (`appine_engine`): `written_code_bytes`, `unmap_written_code`, `trim_dbt_pool`.

## Invariants and gotchas

- Root OOM checks measure host app anonymous+shmem+swap memory (`RssAnon + RssShmem - written_code_bytes + VmSwap`, excluding host file cache), whereas child cgroups and victim scores measure guest VMAs (including file pages; shared pages once per cgroup via `Usage`, once per process in scores, with swap in scores only).
- `resident_in`, `resident_split`, and `plan` exclude borrowed extents from the borrower's own host scans (`Cow::borrowed_pages` counts in full for RSS, `resident_in` checks owner host residency, `Usage` unions host spans).
- `touched_windows` and `swappable_nonresident_pages` rely on every non-zero private anonymous page having a soft-MMU or CoW entry, and on `Vma::present_run` being shrunk or cleared on every unmap, discard, or split.
- Guest faults do not enter the kernel layer and Tier 1 can dirty gigabytes/sec, so polling limits need headroom. Polling skips `memory.max` kills and `memory.high` events while `UNMAPPING != 0`, whereas direct `memory.max`/`memory.high` writes bypass `UNMAPPING`.
- `reclaim_dbt_memory` never flushes live `DbtSpace`s under the BKL (which would stall waiting for runners and cause constant retranslation); `reclaim_droppable` covers sealed droppable VMAs, `INIT`, and `-1000` processes, relying on wipe-on-fork to stay loan-free.
- `failcnt` in OOM klog output is `domain`'s hierarchical `mem_events.max`; under `memory.oom.group`, the picked victim is logged and counted twice in `oom_kill`, matching Linux `mem_cgroup_scan_tasks`.
- `Mm::release` and `Mm::reclaim_droppable` skip private anonymous backing while `HostRegion::has_io_write_pins()` protects an in-flight host write.

## Confirmed bugs / technical debt

- On Android hosts where SELinux blocks `/proc/self/pagemap` and host `VmSwap > 0`, `mincore` cannot distinguish swapped private anonymous pages from untouched pages inside eager (`<= 1 MiB`) or 2 MiB demand-filled spans; OOM scoring scales candidates against host `VmSwap`, while `/proc/<pid>/status` `VmSwap` reports 0.

## Open questions

None.

## To verify

- Linux 6.1 behavioral comparisons (`mm/oom_kill.c`, `fs/proc/task_mmu.c`, `mem_cgroup_scan_tasks`, `task_will_free_mem`) were checked from kernel knowledge rather than against an upstream Linux 6.1 source tree.
