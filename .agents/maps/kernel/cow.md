# kernel/cow Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/cow.md` for the paired decision history (decisions from before the split are D6, D10, D11, D19, D24, D25 and the fork/copy-on-write parts of D15, D16, D18, D20, D22, D31 and D39 in `.agents/decisions/kernel/mm.md`).
>
> Verified: 2026-12-04 (full source-verified refresh; 14 adversarial claims checked: 11 confirmed, 3 partial patched, 0 refuted, 0 external_unverifiable)
>
> Maintained: 2026-12-25 (targeted verification only since the full mapping; latest change: Direct Arena `fork` 47-bit `mmap_top` restore/RO mirror, `memfd_touched_pages` in `lend`/`copy_pinned_anon`, and `repossess`/`cow_break`)

## Responsibilities

`kernel/cow` implements address-space `fork` and lazy-split extent copy-on-write in the soft page tables:

- `Mm::fork`: commit estimation (`commit_too_big`), `anon_vma_fork` identity assignment, per-VMA host backing selection and carving (`carve`, `spare_below`), eager copy of I/O-write-pinned anonymous VMAs (`copy_pinned_anon`), and extent-based lending (`lend`, `LendingPlan`);
- fork-family host-extent loans (`Loans`/`LoanTable`/`Loan`) and per-address-space coalesced guest extents (`Cow`/`Borrowed`/`GuestExtent`);
- CoW fault breaking (`cow_break`), owner recall (`recall_range`/`recall_loans`), borrower materialization with per-leaf rollback (`materialize_range`/`rollback_materialize`), loan return and owner repossession (`return_loans`/`repossess`);
- CoW hooks for VMA mutations, fills, and teardown (`cow_settle`, `cow_unmap`/`give_back`, `fill_anon_non_cow`, `Cow::cow_ranges`/`cow_entries`/`write_around`, `discard_unlent`/`discard_unlent_in`).

Root: in `core/kernel/src/mm.rs`, the `fork` section (`Mm::fork`, `commit_too_big`, `carve`, `spare_below`) and the `Copy-on-write` section (`MmRef`, `Loan`, `LoanTable`, `Loans`, `OwnerReturns`, `Runs`, `Borrowed`, `Cow`, `GuestExtent`, `LendingPlan`, `StagedLeaf`, extent/run helpers, and CoW `impl Mm` methods except `shootdown` and `shootdown_users`, which belong to `kernel/mmu`).

Outside: VMA syscalls, fault dispatch, `finish_write_probe`, `copy_private_file`/`fill_copy`/`unshare`, `touched_windows`, `Drop for Mm`/`release_cow`, and kernel-memory access (`kernel/mm`); host backing, `spare`, `Carved`, `ForkFileView`, deferred release (`kernel/hostmem`); PTE fills, `shootdown`/`shootdown_users`, `quiesce`, `sync`, code groups (`kernel/mmu`); resident accounting, `cow_shared`, `Mm::release` (`kernel/oom`); `clone` (`kernel/process`); futexes (`kernel/futex`).

## Key types

- `MmRef` (`Weak<RefCell<Mm>>`) — weak self-handle (`Mm::me`) stored in loans.
- `Loan` — host-extent sharing record (`len`, `owner: Option<(MmRef, u64)>` cleared on owner exit, inline `first`, overflow `others: Vec<(MmRef, u64)>`). `users()` returns mapcount.
- `LoanTable` / `Loans` (`Rc<RefCell<LoanTable>>`) — fork-family `BTreeMap<usize, Loan>` keyed by page-aligned host start; `bounds` lazily splits intervals (`split_at`), `join_at` rejoins adjacent contiguous extents when `owner`, `first`, and `others` match in order with contiguous guest offsets.
- `Borrowed` — borrowed host span (`len`, `host: NonNull<u8>`, `region: Arc<HostRegion>` pinning owner backing past owner unmap/exit).
- `Cow` — per-`Mm` private-anonymous CoW state: `lent: BTreeMap<u64, u64>`, `borrowed: BTreeMap<u64, Borrowed>`, and `borrowed_pages: u64` maintained in `insert_borrowed`/`remove_borrowed`. Guest extents split/coalesce (`GuestExtent`) independently of host splits; adjacent `Borrowed` spans coalesce only with matching `Arc::ptr_eq(&region)` and contiguous host pointers.
- `LendingPlan` — fork staging buffer (`borrowed`, newly `lent`, `child_runs`, `parent_runs`) pinning borrowed regions until publication or rollback.
- `Runs` — coalesces consecutive `(vma_start, guest, host, len)` PTE updates; never crosses a VMA boundary.
- `StagedLeaf` — per-2 MiB-leaf materialization state (`addr`, `len`, `prot`, `borrowed`, `own`, `&HostRegion`) for provisional upgrade or `ENOMEM` rollback.
- `Vma` CoW/fork fields (`kernel/mm`): `accounted`, `written`, `probe_writes`, `has_anon_vma`, `anon`, `cow`, `fork_view`, `dontfork`, `wipeonfork`, `droppable`.

## Public entry points

- **Process creation** (`kernel/process`): `Mm::fork` (`clone` without `CLONE_VM` after `Mm::quiesce`).
- **Faults and writes** (`kernel/process`, `kernel/mm::Mm::write`, `kernel/futex`): `Mm::cow_break`.
- **VMA mutations, fills, and teardown** (`kernel/mm`, `kernel/oom`): `cow_settle`, `cow_unmap`/`give_back`, `fill_anon_non_cow`, `Cow::cow_ranges`/`cow_entries`/`write_around`, `discard_unlent`/`discard_unlent_in`, `return_loans`, `LoanTable::{orphan_range, shared_stats}`.

## Data flow / lifecycle

### fork

- After `Mm::quiesce`, `Mm::fork` checks commit unless `OVERCOMMIT_MEMORY == 1`: `commit_too_big(ram_and_swap())` skips `!accounted || dontfork`, merges adjacent runs with `same_vma(last, v)` (including offsets, `has_anon_vma`, `anon`), and returns `ENOMEM` if any exceeds RAM+swap (`limit == 0` disables; mode 2 is not emulated).
- Child shares `loans`, `files`, `private_files`, starts on soft-MMU (`direct_arena_eligible = false`, `direct_arena = None`), and copies `brk_start`, `brk`, `vdso`/`vdso_svc`, `code`/`data`/`args`/`env`, `membarrier` (until `execve`), `mdwe` via `inherited_mdwe()` (cleared when `PR_MDWE_NO_INHERIT` is set), `memory_merge`, `auxv`, `exe`/`exe_open`, `dbt_regs`, `memops`, `fills`, `start_stack`, `stack_low`; `child.mmap_top` copies `self.mmap_top` unless `self.direct_arena_eligible`, in which case it restores the 47-bit window `(STACK_TOP - MIN_GAP) & !(PAGE_SIZE - 1)` so the child can map above 32 GiB and use 47-bit canonical library slots.
- Private writable `mmap`/`mprotect` sets sticky `accounted` unless `MAP_NORESERVE` (or `MAP_DROPPABLE`, which sets `noreserve`, `wipeonfork`, `dontdump`, unlocked). Dropping write permission keeps `accounted`; forced kernel writes do not set it; splits, moves, extensions, `MREMAP_DONTUNMAP` remnants, and `fork` preserve it.
- Pre-pass 1 records `spare_below(s)` for each `growsdown` anonymous VMA (free bytes in `v.region` below `v.host` above any lower VMA in the same region; 0 if reserved).
- Pre-pass 2 carves (`carve`) non-`dontfork`, non-`growsdown`, non-reserved, non-heap anonymous VMAs `<= FORK_PIECE_MAX` (1 MiB) from one `spare::anonymous` (`MAP_NORESERVE`) region at host-page alignment. Heap is the anonymous VMA at `page_up(brk_start)` with `len <= HEAP_RESERVE` (256 MiB).
- Pre-pass 3 (`anon_vma_fork`) walks all parent VMAs:
  - Calls `finish_write_probe(s, v)`: if `probe_writes` is active and `!was_written()`, demotes `[s, s + v.len)` RO, calls `shootdown()`, re-samples `was_written()` (restoring `mmu_prot` if a cached writable TLB wrote), and clears `probe_writes`.
  - Computes `own`: `false` for `Shared`; `has_anon_vma && !wipeonfork` for `Anonymous`; for `PrivateFile`, `written` plus either `v.region.is_memfd_written()` (when `v.region.is_memfd()`) or a per-`HostRegion` private-page check (regions `<= FORK_FILE_VIEW_MAX` (64 KiB) without `v.pages` sample `private_pages` once and cache the bitmap for `copy_private_file`; others call `has_private_pages`, defaulting to `true` if pagemap is unreadable).
  - Sets child `anon = 0` when `!own`, inherits `prev`'s nonzero `anon` when adjacent with `same_vma(prev, v)`, else allocates a fresh `ANON_IDS` id. Parent `anon` stays unchanged.
- Per-VMA pass skips `MADV_DONTFORK` and checks `io_pinned = v.region.has_io_write_pins()`:
  - Reserved, `Shared`, and read-only (`prot & WRITE == 0`) non-tmpfs `PrivateFile` without `io_pinned` share `(v.region.clone(), v.host)`; RO private files set `v.cow = true` on both sides (`mprotect` to writable or `write_kernel` later calls `Mm::unshare`).
  - Other `PrivateFile` VMAs call `copy_private_file`: `Fill` remaps privately (`fill_copy`), copies materialized pages differing from the file, keeps shared `Fill`, and is never carved; verified musl `snapshot` and `v.region.is_memfd()` regions with `v.region.is_memfd_written() || v.file.is_none()` allocate anonymous memory and call `copy_nonzero_pages` over `file_len.min(v.len)`; ordinary/tmpfs/`io_pinned`/unwritten-`memfd` private files remap the pinned fd (reusing a parent-pooled idle `ForkFileView` for non-`Fill`, non-tmpfs, non-`snapshot` VMAs `<= 64 KiB` with matching `(offset, len)`) and copy detached private pages up to `file_len.min(file_extent)` via `v.pages.copied`, cached `small_pages`, or `private_pages` in `WINDOW_MAX` (1 GiB) chunks when `written` is set (returning early without copying for unwritten `memfd` regions).
  - Non-reserved `Anonymous` VMAs take their carved slice; else `spare::anonymous_reserved(HEAP_RESERVE)` for heap; else `spare::anonymous_reserved(below + v.len)` offset by `below` when `spare_below > 0`; else `new_anonymous(v.len, writable && !noreserve)`. Written non-`wipeonfork` VMAs queue into `eager_copy` if `io_pinned`, else `cow`. `MADV_WIPEONFORK` and `MAP_DROPPABLE` get zeroed memory with no loans.
  - Child `Vma` clears `locked`, `fork_view`, and `ro_prefilled`, detaches `v.pages`, sets `cow = v.cow && share`, `written = v.written && !wipeonfork`, `has_anon_vma = (Anonymous && id != 0)`, `anon = id`, and clones remaining metadata (`accounted`, `noreserve`, `sealed`, `droppable`, `dontdump`, `wipeonfork`, `growsdown`, `name`, `anon_pgoff`). `insert_vma` populates `shared_maps`, eager PTEs, and resets `present_run`.
- `copy_pinned_anon` copies `eager_copy` VMAs (borrowed spans from owner memory; own touched runs over `[start, end)` for `<= LEND_ALL_MAX` or `touched_windows(start)` via `memfd_touched_pages` [`SEEK_DATA`/`SEEK_HOLE`, zRAM-safe] when `v.region.memfd_backing_at(host)` is `Some`, else `touched_pages` for non-memfd regions, or full gap if unavailable) and calls `child.mmu.fill_shared` + `note_present` (including prot-0 entries for `PROT_NONE`) so later forks discover them.

### Lending and copy-on-write

- **Lending (`lend`, `LendingPlan::map`)**:
  - VMAs `<= LEND_ALL_MAX` (16 pages, 64 KiB) lend `[start, end)` without pagemap; larger VMAs walk `touched_windows(start)` (2 MiB `LEAF_SPAN` windows with present PTEs or CoW extents, merged up to `WINDOW_MAX` = 1 GiB) and sample `memfd_touched_pages` (`SEEK_DATA`/`SEEK_HOLE`, zRAM-safe) for `memfd`-backed regions or `touched_pages` otherwise (full own gap if unavailable). Untouched pages stay zero in child.
  - Borrowed spans re-lend directly from their original owner (`new = false`); already-lent spans lend again (`new = false`); dirty own runs emit `new = true` into `plan.lent` and `plan.parent_runs`. All runs emit into `plan.borrowed` and `plan.child_runs`; `PROT_NONE` (`read_only == 0`) skips PTE runs on both sides.
  - `LendingPlan::map` maps `child_runs` RO via `cow_map_shared`, then downgrades `parent_runs` RO in `parent.mmu` and calls `parent.arena_protect(page, len, ro)` so a Direct Arena parent traps on subsequent writes to lent pages. On parent failure at `i`, it restores `runs[..=i]` (including any partial prefix of run `i`) to `mmu_prot(v.prot)` via `protect_shared` (and `parent.arena_protect(page, len, full)` when `protect_shared` succeeds) and returns `ENOMEM`, keeping earlier loans RO. Declaring `plan` before `child` ensures unpublished `child` drops before `plan.borrowed`'s `HostRegion` handles.
  - On success, `fork` publishes `LoanTable` (`insert_new` / `lend_range`), `child.cow.borrowed`, `self.cow.lent`, and `self.dirty |= !plan.lent.is_empty()` (parent TLB flush waits for `Mm::sync`).
- **Breaking CoW (`cow_break`)**: requires writable `Anonymous` VMA. Borrowed page runs `materialize_range(page, PAGE_SIZE, true).is_ok()`. Lent page runs `recall_range(page, page + PAGE_SIZE).is_ok() && mmu.translate(page, prot::WRITE).is_some()` (if `repossess` demotion failed, the loan is gone and fault handling retries via `try_fault_in`). In `task::handle`, a successful `cow_break` then runs `ensure_arena_mirrored(addr, prot::WRITE)` to mirror/upgrade the page in an active Direct Arena.
- **Borrower materialization (`materialize_range`)**: walks `cow.borrowed_in` clipped by `anon_parts` and split at 2 MiB `leaf_chunks`. Copies `borrowed -> own` and maps `own` via `cow_map_shared`: single-page maps full `mmu_prot`; multi-page (`len > PAGE_SIZE`) maps provisionally `full & !WRITE`. On `ENOMEM`, `rollback_materialize` restores `staged[..len - 1]` to `borrowed` RO, runs `shootdown()` if any leaf was mapped, coalesces contiguous `StagedLeaf` runs per region, and calls `discard_region_host` on runs without `io_write_pins`. On success, multi-page upgrades writable leaves via `protect_shared`, removes `[gva, gva + len)` from `cow.borrowed`, runs `shootdown()`, and calls `return_loans(returned, notify)`.
- **Owner recall (`recall_range`, `recall_loans`)**: clips `cow.lent` to `[start, end)`, walks `anon_parts` (pruning stale `lent` gaps without an anonymous VMA), and detaches `[host, host + len)` via `LoanTable::take_range`. Each surviving borrower runs `mm.borrow().materialize_range(addr, len, false)`. On `ENOMEM`, `recall_borrowers` retains failed borrowers in the `Loan`, `restore_after_recall` reinserts failed + unattempted loans and calls `join_at` on both split edges, `repossess(&done)` restores the completed prefix, and `recall_range` returns the error.
- **Loan return and repossession (`return_loans`, `repossess`)**: `give_back_range` splits `LoanTable` bounds, removes the borrower, calls `join_at` on edges while borrowers remain, or removes the empty `Loan` and queues `(owner, ranges)` if `notify`. Surviving owners run `owner.borrow().repossess(&ranges)`, removing `cow.lent` and calling `protect_shared` in VMA-bounded `Runs` without a shootdown (demotion failure retries on the next write fault); when `protect_shared` succeeds and `direct_arena` is attached, `repossess` also upgrades the arena mirror via `arena.protect(g, n, full)` (ignoring failure since staying RO refaults safely via `ensure_arena_mirrored`).
- **VMA mutations, faults, kernel I/O, and teardown**:
  - `munmap`: `cow_unmap` recalls lent pages and removes borrowed extents; after unmapping PTEs, `give_back` runs `shootdown()` and `return_loans(..., true)` without copying.
  - `mremap` (`move_range`), `MADV_DONTNEED`, `MADV_POPULATE_WRITE`, writable `mlock`/`MAP_POPULATE`, `write_kernel`/`write_force`, and writable `Mm::pin_io` (`pin_user_io` wrapper, capped at `COW_PIN_MAX` = 64 KiB on CoW overlap) call `cow_settle`. Readable `Mm::pin_io` stops before borrowed pages so owner recall cannot race with unlocked `pwrite`.
  - `Mm::write` (`for_each_page`) breaks CoW per page via `cow_break`; no-BKL fast-path writes use `cpu.translate(WRITE)` and fall back to BKL on RO CoW PTEs.
  - `mprotect` (`set_protection`): when `new != 0`, `cow_entries` installs CoW PTEs at their owner/borrowed host addresses with `old & !WRITE` (0 leaving `PROT_NONE`) before changing VMA prot; `protect_entries` applies `effective` (stripping `WRITE` on unwritten anonymous VMAs, and on CoW VMAs applying `effective & !WRITE` first), prefills non-CoW holes up to `v.eager_len()` when leaving `PROT_NONE`, and calls `write_around` to grant `WRITE` on `non_cow_runs` when CoW pages exist and `effective` is writable.
  - `try_fault_in`/`fault_range` restores missing CoW PTEs on read/exec with `read_only(v)` (writes return `false` for `cow_break`). Leaf-window anonymous fills and read-population use `fill_anon_non_cow` and touch borrowed pages in owner host memory.
  - `Mm::release` (`kernel/oom`): remaps borrowed pages in non-kept (`!EXEC && !reserved`) anonymous VMAs in 2 MiB `leaf_chunks` (per-page fallback on `ENOMEM`, adding failures to `retained`), returns remapped borrows via `give_back`, and calls `discard_unlent_in` (invalidating page watches before `discard_region_host`, skipping `io_write_pins`).
  - `Drop for Mm` (`release_cow`): returns all `borrowed` without shootdown; if `lent` is non-empty, orphans `lent` `anon_parts` in `LoanTable` (`orphan_range`) and calls `discard_unlent`. Orphaned pages stay RO even with a sole surviving borrower.
  - Private futex keys (`kernel/futex`) use `(Mm::id, addr)` without breaking CoW; writes call `cow_break`.

## Dependencies (inbound / outbound)

### Inbound

- `kernel/process`: `Mm::fork` (`clone` without `CLONE_VM` after `quiesce`); task run loop calls `cow_break` on write faults.
- `kernel/mm`: `cow_break`, `cow_settle`, `cow_unmap`/`give_back`, `fill_anon_non_cow`, `Cow::cow_ranges`/`cow_entries`/`write_around`, `discard_unlent`/`discard_unlent_in`, `return_loans`, `LoanTable::orphan_range`, `Cow` queries.
- `kernel/futex`: `cow_break` before writing private futex words.
- `kernel/oom`: `LoanTable::shared_stats`, `Cow` extent/count queries, `Mm::release` (`leaf_chunks`, `cow_map_shared`, `give_back`, `discard_unlent_in`).

### Outbound

- `kernel/mm`: `Mm` fields (`vmas`, `me`, `dirty`, `shared_maps`, policy/layout), `same_vma`, `finish_write_probe`, `insert_vma`, `copy_private_file`/`fill_copy`, `touched_windows`, `OVERCOMMIT_MEMORY`, `ANON_IDS`, `Vma::{was_written, prefill_prot, note_present}`.
- `kernel/hostmem`: `HostRegion::{has_io_write_pins, is_memfd, memfd_backing_at}`, `ForkFileView`, `spare::{anonymous, anonymous_reserved}`, `Carved`, `Mm::new_anonymous`, `discard_region_host`, `copy_nonzero_pages`.
- `engine/mmu`: `Mmu::{map_shared, fill_shared, protect, protect_shared, translate, invalidate_page_watches}`.
- `kernel/mmu`: `shootdown`, `arena_protect`, `ensure_arena_mirrored`.
- `appine_hal`: `ram_and_swap`, `page_size`, `touched_pages`, `memfd_touched_pages`, `has_private_pages`, `private_pages`.

## Invariants and gotchas

- Lent and borrowed pages are never writable in place, even for a sole orphan borrower. `Mm::translate` does not break CoW, so kernel writers must break or settle CoW first.
- Every private anonymous page with content has a soft PTE except borrowed pages in a `PROT_NONE` VMA (merged into `touched_windows` from `Cow::cow_ranges`).
- `Loans` and `Cow` use `Rc`/`RefCell` under the BKL only; `borrow-check` builds assert no borrow spans a BKL release.
- CoW never mutably borrows two `Mm`s at once (`recall_range` uses shared `mm.borrow().materialize_range`), so `return_loans` borrows owners directly (`owner.borrow().repossess`) to fail loudly on aliasing bugs, and `LoanTable::lend_range` asserts existing loans cover the full re-lent interval.
- Host `mincore` reports zram-swapped pages as absent, so `fork` reads `/proc/self/pagemap` (`touched_pages`, `private_pages`, `has_private_pages`, `host_write_observed`) for private anonymous/file regions and `lseek(SEEK_DATA/SEEK_HOLE)` (`memfd_touched_pages`) for `memfd`-backed Direct Arena regions (which also detects pages touched only via `[H_BASE + gva, ...)`).
- `fork` publishes `LoanTable`, guest `Cow` maps, and `self.dirty` only after all PTE updates succeed; rollback restores only newly lent `parent_runs`, keeping prior loans RO.
- Multi-page `materialize_range` stages leaves RO until every leaf succeeds; `rollback_materialize` shoots down before `discard_host` on unpinned runs so sibling threads never see a torn rollback.

## Open questions

None.
