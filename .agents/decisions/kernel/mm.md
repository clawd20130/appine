# Guest memory (kernel/mm) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: kernel/mm"`
>
> Last distilled: 2026-12-24 (HEAD = d6abf024). D1–D17 were seeded by hand from the retired design
> doc §5 and the round records in `docs/rounds/`, so their sources cite rounds; later entries cite
> commits.

## Constraint index (compressed active decisions)

> Full text of D1, D2, D4, D6–D9, D11–D17, D19–D21, D23–D26: `git show 248d79f637c8f05dadc6ef9fdb0733c568c6a468:.claude/decisions/kernel/mm.md`
> Full text of D3, D5, D10, D28–D33, D36, D38–D39, D41–D44: `git show 597290948791d48aa8074f338e2dba5f0fc6cfab:.agents/decisions/kernel/mm.md`

- **D1** — Guest memory uses a software radix page table per address space and a software TLB per thread, never emulated ARM translation hardware, and the TLB layout is a contract with the Tier 1 translator, which inlines the check (design review 2026-10-24, round 23)
- **D2** — Unmapped host memory is released only after the other threads are quiesced (the graveyard) and then after the BKL drops (a thread-local list), so any new path freeing host memory under the BKL must use the same deferral, and the OOM killer skips a round while releases are pending (rounds 04, 29, 36, 109)
- **D3** — Host memory is requested as accounted or `MAP_NORESERVE` from the guest's prot and flags (including shared anonymous `MAP_NORESERVE`) rather than the always-read-write host mapping, so host and guest commit views can differ (rounds 10, 179, 199; 5d23297)
- **D4** — New `PROT_NONE` mappings get no page-table entries, so mprotect away from `PROT_NONE` must rebuild them, and `MADV_DONTNEED` hands whole host pages to the host's madvise while zeroing partial ones on 16 KB hosts (round 12)
- **D5** — truncate, ftruncate and `O_TRUNC` remove PTEs past the new EOF and sync every affected address space (caller included) before shrinking the host file so stale translations cannot raise host `SIGBUS`, though a failed host shrink leaves mappings clipped until remapped (round 12; 400817d)
- **D6** — fork finds the pages the host touched through `/proc/self/pagemap`, never `mincore` (which reports zram-swapped pages as absent), and lends every page of mappings of at most 16 pages or when pagemap is unreadable (rounds 13, 26, 179)
- **D7** — VMAs are never merged and each keeps its own host memory, so `same_vma` treats adjacent pieces as one Linux VMA (D22) and must compare every flag shown in maps and smaps, and the guest's `max_map_count` is enforced per address space (rounds 17, 18; e03c0cc)
- **D8** — The first brk growth reserves 256 MB of `MAP_NORESERVE` host address space that later growth lengthens as one VMA and fork recreates, with growth beyond it falling back to separate mappings (round 17)
- **D9** — execve reserves host memory below the main stack down to `RLIMIT_STACK` (at most 8 MB), and the stack grows into it and then into chunks about as large again, but only at syscall entry, for signal frames and on failed accesses through the user-copy helpers and `/proc/<pid>/mem`, never through direct `Mm::read`/`write` (round 22; e03c0cc)
- **D10** — fork lends written private anonymous pages read-only in soft page tables (borrowers copy on write, owners recall before writing), and `translate` does not break CoW so kernel write paths must break CoW or fault the page in first (round 26; e4d3386)
- **D11** — When the last borrower returns a lent page, the owner's entries get the VMA permission back at once instead of waiting for a write fault (round 26)
- **D12** — Read-only private mappings of files with a trusted content version share one kernel-wide read-only host mapping, so a VMA must copy before it becomes writable, and a missed copy faults instead of corrupting other processes' code (round 28)
- **D13** — Address spaces of the same executable with consistent executable layouts share one Tier 1 translation space, a diverging member leaves for good with a shootdown, and the last member to leave must not leave other members' translations behind (rounds 108, 181)
- **D14** — Private anonymous host ranges are discarded with `MADV_DONTNEED` and reused for the next request of the same size and accounting class (up to 32 ranges per size, 256 MB in all), and must be discarded before reuse so guests never see stale data (round 109)
- **D15** — fork carves the child's small mappings, heap and stack from a pool of pre-mapped host memory refilled after the BKL drops, a carved region is returned only when all its pieces are unmapped, and pool misses and mappings over 1 MB still mmap under the BKL (round 109)
- **D16** — Mappings over 1 MB (except executable ones) get page-table entries on first access in 2 MB leaf tables, so every private anonymous page with content must have an entry and any kernel path writing guest memory directly must fill it, since fork and RSS look only where entries exist (round 179)
- **D17** — A private anonymous mapping that has been `PROT_NONE` since creation holds no host memory until it becomes accessible or the kernel writes into it, and its fake host base must never be dereferenced (round 199)
- **D19** — `MADV_WIPEONFORK` and `MADV_DONTFORK` are VMA flags that fork honours (dontfork VMAs are skipped, in the commit check too, and wipeonfork ones are never lent, so the child gets zeroes), and every path that copies a VMA must carry them along with dontdump (e020977)
- **D20** — mm.rs, syscall/mem.rs and oom.rs read in the order their code runs (mm.rs in the sections Address space, Consistency and code, Copy-on-write, Introspection types and Host backing), so new code goes where it runs rather than at the end of `impl Mm` or of the file (80d41b5)
- **D21** — mremap with an old length of 0 duplicates shared mappings in 6.1's error order, mapping shared files again and cloning shared anonymous and SysV VMAs onto the same host memory, so a copy's `file_len` is capped at its host region's end and need not equal its length, and SysV copies count as attachments per kernel/ipc D2 (5dcf7db)
- **D23** — mlock, mlock2 and munlock validate and page-align their range in the syscall with `do_mlock`'s arithmetic before calling `Mm::set_locked` (09188ec)
- **D24** — `vm.overcommit_memory=1` makes fork skip `commit_too_big` (kernel/procfs D16), while mode 2's strict accounting is not emulated and behaves as 0 (42d2ffe)
- **D25** — `Mm::fork` copies the membarrier registrations, as Linux's `dup_mm` copies `membarrier_state` (cbf7267)
- **D26** — `resident_split` sorts whole VMAs into anonymous, file and shared pages for status's Rss lines (kernel/procfs D20), counting a written private file mapping as anonymous, and shares `shmem_like` with core dumps (566da95)
- **D28** — `Mm::mapped_above` checks whether the last VMA ends above an address (like Linux's `find_vma`) to choose `SEGV_ACCERR` vs `SEGV_MAPERR` for forced signal-frame `SIGSEGV`s (kernel/signal D18) (41bd6ec)
- **D29** — OOM checks, code-view release and load-average sampling stop only via `Shared::stop_checks`, using SeqCst stores/loads on `checks_idle` and every task's `sleeping` flag so a fast-path waking thread never leaves checks stuck off (5d23297)
- **D30** — File mapping identities use host `st_dev` and `st_ino` as `u64` without casts on the remaining aarch64 Linux/Android hosts (hal D1), which would require re-casting on a 32-bit target (7c5e636)
- **D31** — Private futexes key on non-reused `Mm::id` and user address (no mapping or CoW break needed), while `shared_maps` tracks all writable shared mappings so shared-anon futexes take the BKL path, leaving a brief window in mmap/shmat before recording (kernel/process D32) (f6a82cc, 5d7b936)
- **D32** — `Oom::stuck` skips victims that outlive a second until their last thread ends, `badness` scores unclamped as `oom_badness` (skipping vfork children whose `Task::vfork` must clear in `release_mm`, omitting swap/page tables), and `proc_score` scales against host RAM plus swap for `oom_score` (kernel/procfs D30) (b43ff37, 39ea702)
- **D33** — `MADV_REMOVE` forwards whole host pages to host `MADV_REMOVE` and zeroes edges or refused ranges (tmpfs accounting updates only on recount), and `MADV_DONTNEED` refills the vDSO from its image (dropping debugger breakpoints) (5d7b936)
- **D36** — madvise counts every advice value refused up front (KSM, THP, hwpoison, plus invalid test advice) as an unimplemented path (kernel/signal D24) (99b4216)
- **D38** — `Mm::map_vvar` maps host live vvar pages below the vDSO as a read-only foreign Shared VMA (`[vvar]`, never written/unmapped/discarded, omitted from RSS/smaps/core dumps), and `Mm::vdso_syscalls` patches svc clock stubs on entering an offset time namespace (restored across discard) (kernel/signal D4, hal D18) (16364c0)
- **D39** — Shootdowns kick threads in guest code without holding later entrants out (only `quiesce` does), so `mprotect` updates per VMA without relying on a prior shootdown: drop write, install RO CoW entries, then restore write in runs around them (f51f688, 04163e7)
- **D41** — `Mm::code` and `Mm::data` record main-program `start_code`/`end_code`/`start_data`/`end_data` from the loader (copied at fork) alongside `brk_start` and `start_stack` for `/proc/<pid>/stat` (kernel/procfs D34) (6d9a9e8)
- **D42** — `mremap` moves (`MREMAP_MAYMOVE`, `MREMAP_FIXED`, `MREMAP_DONTUNMAP`) check `move_room` before mutating and re-insert via `place_vma`, so any new `move_range` caller must check `move_room` first (a host PTE allocation failure in `move_entries` still leaves a partial move) (004f5be)
- **D43** — `READ_IMPLIES_EXEC` (cleared on every execve) adds `PROT_EXEC` to readable mmaps (except on noexec mounts or for writable requests under MDWE), per-VMA `Mm::protect` where `may_exec` and MDWE permits the change, and `Mm::brk`'s heap (splitting differing permissions into a new VMA) (5760479, d72bdef7)
- **D44** — Cgroup `memory.current` uses `mm::Usage` via `Mm::plan` to merge overlapping host spans and measure each shared host page once in one mincore pass (lending across cgroups still charges both, and distinct host addresses per process would double-count) (kernel/procfs D5) (1d3d559)

> Full text of D27, D34–D35, D37, D40, D45–D58: `git show 408a94cd4ca8d1c91fe5bcf3b07b1cec5f7253f2:.agents/decisions/kernel/mm.md`

- **D27** — For written private file VMAs, `MADV_DONTNEED` (`discard`) passes whole host pages to host `MADV_DONTNEED` via `discard_file_host` and returns `Reread` ranges for 16 KB partial pages or unshared anonymous copies to refill from the store object via `Mm::fill_private` (queueing executable invalidation; later file writes do not show in re-read copies) (8127cfe)
- **D34** — `munmap`, `mremap`, and `MAP_FIXED` call `reap_shm` for destroyed SysV shm segments (kernel/ipc D7), and `Mm::can_write` is removed so callers rely on actual `UserSlice` writes rather than VMA pre-checks when partial faults matter (5d7b936, 15347732)
- **D35** — `process_mrelease` calls `Mm::release` (re-pointing borrowed pages without copying, leaving lent/executable/reserved mappings intact, discarding other written private pages; never reuse `discard`) once every sharing `ThreadGroup` is `exiting` without a core dump, while `process_madvise` stays `ENOSYS` (b141001, 39ea702, 983fc3d)
- **D37** — Store mappings unshare backed files before writable shared admission, pin private file backing as needed, and refill from the pinned read descriptor after extent changes, synchronizing all affected address spaces before shrinking backing and preserving guest mappings on provider writes (df6ee70, 523ae8a9, 568b6a48, f495f2cc, 68130f74)
- **D40** — FUSE mappings retain their source per mapping, share filled pages through a per-inode sparse memfd, and revoke translations and stale fills across mappings on range changes so an outstanding read never restores an invalidated page (c008749, 3957a03, b421eac0, 576501d3)
- **D45** — Guest GPU mappings retain coherent renderer storage in shared, aligned, non-growable, non-executable VMAs across fork, splits, and TLB invalidation so closing a GEM handle leaves live mappings intact (87c7d9db)
- **D46** — `Mm::memops` tracks read-only non-FUSE versioned `PrivateFile` executable mappings across fork (narrowed to the verified bundled musl snapshot per kernel/exec D2, kernel/mmu D5) and prunes centrally in `Mm::sync` (including after `write_force`), so internal `Mm::map` callers skipping `sync` do not publish new memops until the next `sync` or `code_space` creation (f2690b02, 9b3b6860)
- **D47** — `BundledLibc` records its snapshot memfd's `(st_dev, st_ino)` (kept open by the global `OnceLock`) and `Mm::map` keys `FileMaps` by `[snap_dev, snap_ino, offset, len, 0, size]` so dynamic Alpine processes share host mappings of the verified snapshot (c8f01dbf)
- **D48** — When `len >= LEAF_SPAN` (2 MiB), `Mm::find_free` searches top-down for a 2 MiB-aligned gap first for `stlb` superpage hits and falls back to `PAGE_SIZE` alignment when fragmented or constrained (42d49fc0)
- **D49** — Non-destructive `madvise` coalesces host-page-aligned `AdviseRange` slices holding `Arc<HostRegion>` (skipping reserved/foreign/GPU/FUSE `Fill`/untouched anon; keeping `NORMAL`/`RANDOM`/`SEQUENTIAL` file-only so recycled anon regions stay unsplit), prefills RO non-FUSE file PTEs up to 4 GiB, forwards unlocked via `appine_hal::advise` (exclude any future `HostRegion` needing BKL-only drop), handles `MADV_POPULATE_READ` explicitly, and fetches cold FUSE pages unlocked for `mlock`/`WILLNEED` (d0945a96, 20631a25, b3b7ee74)
- **D50** — File-backed VMAs hold `MountPin(MountId)` via `Mm::set_mnt` so detached mounts stay pinned while mapped, `move_range`/`munmap` keep moved SysV `v.shm` bases and `Mm::vdso` synchronized (partial vDSO move clears `Mm::vdso` to 0), `MREMAP_DONTUNMAP` preserves `VmaFlags`/`mnt` on remnants and calls `reap_shm`, and `Fill::store` records only complete pages on short FUSE replies unless at EOF (0e02d7cd)
- **D51** — `Mm::fault_past_eof` checks VMA permissions before `SIGBUS`, `populate_mlock` stops at `PROT_NONE` (`ENOMEM`; `mlockall` still ignores it) and settles/atomically write-faults writable private anon without inflating RO/CoW RSS, `resident_in` (kernel/oom area) skips untouched anon and `cow.borrowed` pages, and `Mm::discard` unshares written `cow` private-file VMAs before reverting (2609ab43)
- **D52** — `Mm::discard` branches explicitly on mutually exclusive `Backing::Anonymous` and `Backing::PrivateFile` variants, so any future `Backing` kind needing `MADV_DONTNEED` must add an explicit branch (3a90a0ef)
- **D53** — Shared anonymous `mremap` regrowth and duplication reuse the original host region bounded by its backing length and preserve or update the SysV attachment base, with RSS and pagemap walks obeying the same extent (54ce6b50, 74584914)
- **D54** — File mappings share pinned read descriptors across a fork family, retain executing image references, derive prefill rights and refreshed tail extents from the actual VMA, and invalidate aliases on hole removal (68b70897, 93a9b204, 71790fde, 11816722)
- **D55** — Kernel copies retry missing FUSE pages and validate the complete forced-write range against `contents_len` before CoW or storage mutation so a valid prefix is never mutated on an invalid forced write (4309ef58, 30e5002e, f985c1f8, 865d24c1, 6084b8af)
- **D56** — Page walks read reserved pages as zero and re-evaluate file extents after growth so a cached prior EOF never hides newly accessible bytes (25b0f2a0)
- **D57** — Range operations use one next-VMA walk preserving Linux's per-operation hole/progress rules, and publish or roll back `shared_maps` membership around page-table changes (c3514220, 3de64361)
- **D58** — `MAP_LOCKED`, future `mlock`, and growth check `RLIMIT_MEMLOCK` up front with operation-appropriate Linux errors, distinguishing a zero unprivileged allowance from exhausted capacity (99b74cef)

## Active (full detail)

### D18: kernel/mm covers VMA semantics and memory syscalls, with soft-MMU, OOM, CoW and host backing split out
- **What**: kernel/mm covers address-space VMA semantics, layout, `[vvar]`/vDSO mapping, memory syscalls (`syscall/mem.rs` except `process_mrelease`), FUSE `Fill`, fault order, `uaccess.rs`, file EOF/truncation/moves and maps/core-dump views (keeping `.agents/maps/kernel/mm.md` condensed in place rather than splitting a fifth child), while the soft-MMU belongs to `kernel/mmu`, memory accounting and OOM to `kernel/oom`, fork/copy-on-write to `kernel/cow` and host backing to `kernel/hostmem`.
- **Why**: Splitting four child modules brought `kernel/mm.md` under the single-read budget from 48,272 B (104.8%), and subsequent growth past 80% was handled by condensing in place to 32,660 B (70.9%) and repointing object-unsharing/seals references to `kernel/fileio`.
- **Tradeoffs**: VMA mutations that settle CoW or allocate/discard host regions cross into `kernel/cow` and `kernel/hostmem`, section boundaries inside `mm.rs` live in `.agents/MODULES.md`, pre-split decisions stay here, and condensing in place leaves less growth headroom than another split.
- **Watch out**: VMA paths must preserve `kernel/cow`'s no-in-place-write rules, `kernel/hostmem`'s `RESERVED_HOST`, foreign/GPU and deferred-unmap contracts and `kernel/mmu`'s `sync` tracking, large memory-syscall additions may push `kernel/mm.md` back toward the 80% read budget, and open map bugs remain (shared-anon `mremap` regrowth, approximate `madvise`/VMA boundaries, whole-range gap failures and FUSE non-page-cache semantics).
- **Source**: cd53f35, 44a21b7 (scope since extended by 3f3db11 and d2b1dc3; bug list since updated by 3f3db11, 1459292, 4e64e74, 400817d, 5d23297, d9e1f0c and 5760479); 36083476; 20137e4c; cf029f9a; 8a17e4a9; d053be24; 60790c14; 39e55b4b; 610d623f; 4fcd3e13

### D22: Linux VMA boundaries are computed over unmerged pieces
- **What**: `same_vma` decides which adjacent pieces form one Linux VMA (contents source, backing, protection, flags, grows-down and an `anon` identity that fork renews per parent VMA) for maps, mremap's one-VMA rule and `PROT_GROWSDOWN`; mprotect follows `do_mprotect_pkey`; a guard gap below grows-down VMAs and `MMAP_MIN_ADDR` (32768) bound placement; and failed kernel accesses grow stacks. Joining also checks anonymous page offsets, lazy anon_vma state, permitted execution, noreserve and sticky accounting, preserving faulted offsets across moves.
- **Why**: With VMAs never merged (D7), maps, mremap, `PROT_GROWSDOWN`, merging after fork, stack growth on kernel accesses, partial mprotect and mmap_min_addr all differed from Linux, as Starnix's mmap tests showed.
- **Tradeoffs**: fork reads pagemap once per written private file mapping's host region (hal D12), `anon_vma` is still approximated, and direct `Mm::read`/`write` callers do not grow stacks.
- **Watch out**: mremap now refuses ranges spanning differently flagged pieces with `EFAULT` (as Linux before 6.17), partial mprotect leaves earlier VMAs changed on error, and the fork pagemap read may show in fork-heavy benchmarks.
- **Source**: 1459292, e03c0cc, 9d0ad1b6, ab417943

### D59: Unmap prepares fallible demotion before changing CoW or host state

- **What**: Prepare all mapped spans before two-phase teardown, use one unmap for single-step paths, and route truncation clipping and FUSE invalidation through `unmap_or_clear_superpages` to fall back to `Mmu::unmap_noalloc` on superpage-demotion OOM.
- **Why**: A boundary-superpage allocation failure could otherwise leave half a teardown committed or leave live PTEs past truncated EOF (risking host `SIGBUS`) or for invalidated FUSE pages.
- **Tradeoffs**: Preparation adds a boundary walk for two-phase callers, and demotion OOM on file or FUSE unmaps incurs a demand fault and expires `PageWatch`es across the cleared 2 MiB superpage.
- **Watch out**: An ordinary failed `munmap` must preserve valid watches, and any future VMA kind placed inside a file or FUSE 2 MiB superpage must remain demand-refaultable from its backing without losing state.
- **Source**: d7a28ce2, f2d15cfd, 33e95609, e9761fd4

### D60: `MREMAP_DONTUNMAP` remnants preserve `anon_pgoff` and unlink `anon_vma` only on whole-VMA moves

- **What**: After fixed-target unmapping, `Mm::mremap_dontunmap` computes the logical `[vma_start, vma_end)` via `vma_start`/`vma_end`, retains `anon_pgoff` on anonymous remnants, resets `anon` and `has_anon_vma` once only when the whole logical VMA moved, clears `locked` across `[vma_start, vma_end)` in one scan after `move_range`, and guards `Mm::dump_page` against `v.reserved()`.
- **Why**: Unconditionally resetting anonymous remnants and unlocking only the moved slice split partial `MREMAP_DONTUNMAP` VMAs, dropped non-linear page offsets, and duplicated per-backing reset logic.
- **Tradeoffs**: Preserving `anon_pgoff` on whole-VMA moves matches Linux 6.1 rather than newer kernels that reset unfaulted `vm_pgoff`, and the single unlock scan relies on `[dst, dst + len)` staying disjoint from `[vma_start, vma_end)`.
- **Watch out**: Consumers of `has_anon_vma` must still check `written` and `reserved()` because partial remnants can retain `has_anon_vma` without host backing, and `vma_start`/`vma_end` must stay computed after fixed-target `munmap`.
- **Source**: d747205b, 8a839900

### D61: `brk`, `map_anonymous`, and in-place `mremap` growth are bounded by `1 << VA_BITS` inside a 47-bit default map window

- **What**: Keep `STACK_TOP = 1 << 47` as the default map window (`mmap_top`), reject `brk_limited` and `map_anonymous` ranges ending past `1 << VA_BITS`, and share `Mm::range_fits(start, len, limit)` across `hint_fits` (`mmap_top`) and `mremap_limited` in-place growth (`1 << VA_BITS`, after checking `offset == tail.len`) for overflow, free-space, and `STACK_GUARD_GAP` clearance.
- **Why**: `brk_limited` could insert lazy VMAs past the 48-bit `TASK_SIZE` while `mremap_limited` rejected valid in-place growth of `MAP_FIXED` mappings in `[mmap_top, 1 << 48)` and duplicated `hint_fits`'s clearance checks.
- **Tradeoffs**: Non-fixed `mmap` hints above `mmap_top` still fall back below it while mappings right below `mmap_top` can now grow in place above it when unblocked (matching Linux 6.1's `vma_expandable`), and `Mm` carries one private clearance helper.
- **Watch out**: Every future VMA insertion path must enforce `end <= 1 << VA_BITS` so no untranslatable VMA enters the 48-bit soft-MMU.
- **Source**: 7e2143cf, ee941aed

### D62: Batched `tmpfs` faults, in-place `FilePages` `mprotect`, and pagemap-backed `probe_writes`/`MADV_DONTNEED` fast paths

- **What**: Batch `tmpfs` faults via `Mm::fault_range` and `FilePages::admit`, restrict tracked-file `mprotect` PTEs in place without setting `dirty` on upgrades, start eager writable private anonymous VMAs writable via `Vma::probe_writes`/`finish_write_probe`/`was_written` and keep soft PTEs intact (expiring `PageWatch`es) in `discard_with_pagemap` on pagemap-readable hosts, and skip `reconcile_mapping` when `MappingObject` indicates it is unnecessary.
- **Why**: Single-page `tmpfs` faults, unconditional lazy `anon_vma` first-write traps, whole-VMA `FilePages` unmaps on `mprotect`, and unconditional private anonymous `MADV_DONTNEED` soft-PTE zapping and shootdowns regressed memory-heavy and multi-threaded workloads.
- **Tradeoffs**: Splits behavior across pagemap-readable (Linux) and pagemap-denied (Android) hosts and requires resolving `probe_writes` before every VMA split, merge, fork, remap, `mprotect`, or discard.
- **Watch out**: Read `was_written()`, call `finish_write_probe` before VMA mutations, and inherit `probe_writes` only on pieces at most `EAGER_MAX` long because larger `mremap` extensions exceed the pagemap buffer and must fault on first write.
- **Source**: b38371ff, 6ee31f08

### D63: VMA seals, MDWE and droppable mappings follow Linux 6.12

- **What**: Seals protect mapping ranges, memory-deny-write-execute (MDWE) blocks writable executable mappings and later execute gains, and `MAP_DROPPABLE` creates unlocked, unreserved anonymous memory that is wiped on fork and excluded from dumps.
- **Why**: Callers rely on atomic seal checks before unmap, fixed replacement, remap or heap shrink, and on discard advice respecting seals on non-writable private anonymous memory.
- **Tradeoffs**: `mseal` validates coverage and split capacity and destructive range changes check seals up front, while `mprotect` and discard advice can leave earlier VMAs changed on error.
- **Watch out**: Preserve seal and droppable flags across VMA edits, reject `MADV_KEEPONFORK` and `MADV_DODUMP` on droppable memory, and keep the post-6.12 `MADV_GUARD_*` operations disabled.
- **Source**: d72bdef7

### D64: Anonymous VMA names determine region boundaries and procfs labels

- **What**: Keep names on VMA pieces, stop heap extension and stack grouping at name boundaries, use `Mm::memory_merge` to mark eligible private anonymous regions in smaps, and skip holes in `mapped_ranges` for `PAGEMAP_SCAN`.
- **Why**: Linux distinguishes an empty name (`[anon:]` or `[anon_shmem:]`) from a cleared name, which restores the default label such as `/dev/zero (deleted)` on writable shared anonymous memory.
- **Tradeoffs**: Special labels for vDSO, vvar, heap and stack take precedence, and shared anonymous mappings still expose zero device, inode and offset fields.
- **Watch out**: Skip splits on unchanged names and preserve the rename errors for ineligible backing (`EBADF`), split capacity (`EAGAIN`) and a required vDSO or vvar split (`EINVAL`).
- **Source**: 3dbd72b8, 44857822

### D65: `find_free` enforces `mmap_min()`, `fault_past_eof` uses effective protections, and `is_vdso_start` guards zero bases

- **What**: Unify `find_free` candidate clamping so both intermediate and bottom gaps honor `mmap_min()`, test arm64 effective permissions via `mmu_prot(v.prot)` in `fault_past_eof`, and use `Mm::is_vdso_start(start)` (`self.vdso != 0 && start == self.vdso`) across `dump_regions`, `discard_with_pagemap`, `exec_source`, and `MADV_FREE`.
- **Why**: Intermediate `find_free` gaps bypassed `mmap_min()`, raw `v.prot` checks in `fault_past_eof` diverged from arm64 effective read rights on write-only mappings, and `start == self.vdso` misidentified address 0 as the vDSO when `self.vdso == 0`.
- **Tradeoffs**: Unifies the gap-clamping and vDSO-start checks in place while leaving `mremap` post-move failure rollback as tracked technical debt in `.agents/maps/kernel/mm.md`.
- **Watch out**: `core/kernel/src/signal.rs` still computes `cx.mm().vdso + sigreturn_offset()` without a `vdso != 0` guard when `SA_RESTORER` is unset, and new vDSO base checks must go through `Mm::is_vdso_start`.
- **Source**: 380ff224

### D66: `FileKind::AlsaPcm` maps ring offset 0 via `Mm::mmap_gpu` and returns `ENXIO` for status/control offsets

- **What**: `syscall/mem.rs` validates shared, non-executable, non-grows-down flags on `FileKind::AlsaPcm`, delegates offset 0 to `Mm::mmap_gpu` for the audio ring buffer, and returns `ENXIO` on status/control offsets (`0x80000000`/`0x81000000`) so `alsa-lib` uses `SNDRV_PCM_IOCTL_SYNC_PTR`.
- **Why**: `MMAP_INTERLEAVED` clients map `/dev/snd/pcmC0D0p` at offset 0 for ring I/O and probe status/control offsets to choose between mmap pointers and `SYNC_PTR`.
- **Tradeoffs**: Omits direct mmap status and control pages in favor of arm64-standard `SNDRV_PCM_IOCTL_SYNC_PTR`.
- **Watch out**: Audio clients that ignore `ENXIO` on status or control mmap without falling back to `SYNC_PTR` would fail.
- **Source**: becaa503

### D67: `FileKind::HostOwned` maps read-only regular host memfds via `Mm::mmap_file_fd`

- **What**: `syscall/mem.rs` calls `fstat` on `FileKind::HostOwned`, returning `ENODEV` for non-regular host fds (such as pipes) and `EACCES` for writable `MAP_SHARED` requests on read-only fds, and maps regular host memfds through `Mm::mmap_file_fd` with `ro = true`.
- **Why**: `libxkbcommon` and Wayland clients `mmap` read-only keymap memfds received over host-bridged `SCM_RIGHTS` as `FileKind::HostOwned`.
- **Tradeoffs**: Restricts `HostOwned` mappings to read-only regular host files and intentionally leaves writable shared host mappings unsupported.
- **Watch out**: Keep guest `SIGBUS` handling consistent with existing file-backed mappings if a host backend sends a truncated or sealed-shrunk memfd.
- **Source**: 7ed6797e

### D68: `Mm::munmap` and `Mm::protect` skip zero-PTE shootdowns and `graveyard` pinning, and note `EPHEMERAL_CLOSED`

- **What**: `Mm::munmap` probes `self.mmu.next_present(lo, hi) < hi` per coalesced span (invalidating page watches when absent, pushing non-reserved `vma.region` to `graveyard` and setting `dirty = true` only when `had_pte` holds) and notes `tl_sweep::EPHEMERAL_CLOSED` on ephemeral VMA removal and `Mm::drop`, while `Mm::protect` checks `next_present` before permission-loss mutations and `!pagemap` `MADV_DONTNEED` keeps soft-PTE zapping intact.
- **Why**: Unmapping `PROT_NONE` guard reservations or unfaulted `> EAGER_MAX` VMAs with zero soft PTEs previously triggered unnecessary multi-thread TLB shootdowns and `graveyard` pinning, and ephemeral VMA teardown needed to trigger deferred memfd reclamation.
- **Tradeoffs**: Adds one `next_present` radix-tree probe per unmapped or downgraded span (O(1) on empty subtrees) while preserving D2's BKL-deferred host unmap via `HostRegion::drop`.
- **Watch out**: Any future code zapping a soft PTE must still set `dirty = true` or shoot down immediately so no thread can retain a cached soft-TLB entry for an absent PTE.
- **Source**: 3a3fe189

### D69: Executable VMA mutators classify private JIT changes through `ExecChanges`

- **What**: Route `Mm::protect`, `Mm::munmap`, `Mm::insert_vma`, and `Mm::write_kernel` through `ExecChanges::record_vma` / `is_private_vma` (keeping `code_ranges` invalidation and `dirty` permission-loss shootdowns intact) while calling `exec_changes.mark_full()` on `extend_down`, `grow_tail`, `grow_heap`, `place_moved_vma`, and OOM rollbacks (paired with `kernel/mmu` D26).
- **Why**: Unconditionally setting `Mm::exec_changed = true` forced full code-group and disk-source scans on non-vDSO private anonymous or shared JIT W^X transitions.
- **Tradeoffs**: Ungrouped non-vDSO anonymous or shared executable `mmap`/`munmap`/`write_kernel` calls no longer trigger `Mm::needs_sync()` unless they also record `code_ranges` or `dirty`, while rare executable growths and moves remain conservatively full-synced.
- **Watch out**: `Mm::munmap` must continue calling `note_exec_vma` before clearing `self.vdso = 0` so unmapping the vDSO still triggers `ExecChanges::full`.
- **Source**: 0c910c0f

### D70: Shared libraries are placed at canonical Build-ID virtual address slots

- **What**: Place unhinted non-fixed `MAP_PRIVATE` offset-0 `PROT_READ` regular file mappings with `disk_content` via `Mm::canonical_key_for_map` and `Mm::find_canonical_free` over fixed `[CANONICAL_LIB_START, CANONICAL_LIB_END)` (`30 TiB` of 2 MiB-aligned slots, up to 16 collision probes validated against `mmap_min()` and `range_fits(..., mmap_top)` before falling back to `find_free`).
- **Why**: Deterministic virtual addresses for position-independent shared libraries across processes, `dlopen` orders, and `RLIMIT_STACK` values let Tier 1 `.dbt` disk caches and `templates.arena` entries reuse translations without VA-mismatch duplication, including `-z separate-code` libraries whose initial `mmap` omits `PROT_EXEC`.
- **Tradeoffs**: Adds one cached metadata lookup (and a 4 KiB stack `pread` on first miss) to unhinted offset-0 `MAP_PRIVATE` regular-file `mmap`s, and trims contiguous top-down anonymous `mmap` headroom above `CANONICAL_LIB_END` to `2 TiB`.
- **Watch out**: Processes whose huge `RLIMIT_STACK` pushes `mmap_top` below `0x6000_0000_0000` fall back to `find_free` without canonical sharing, and workloads requiring a single `> 2 TiB` contiguous unhinted anonymous mapping below `STACK_TOP` should be monitored.
- **Source**: 56b0c450

### D71: Glibc aligned anonymous library reservations route to canonical Build-ID slots

- **What**: For unhinted non-fixed `PROT_NONE | MAP_PRIVATE | MAP_ANONYMOUS | MAP_DENYWRITE` requests, `syscall::mem::mmap` consumes the per-thread `Task::last_ro_regular_fd` hint, validates it as an open non-pseudo, non-tmpfs, readable, non-writable, non-`noexec` regular file via `Mm::canonical_reserve_key_for_fd`, and passes the key to `Mm::map_with_canonical_key` so `find_canonical_free` returns a 2 MiB-aligned canonical slot.
- **Why**: glibc 2.41 `ld-linux-aarch64` reserves 64 KiB-aligned shared libraries with an anonymous `PROT_NONE | MAP_DENYWRITE` mapping before overlaying the file via `MAP_FIXED`, bypassing file-backed `canonical_key_for_map` and dropping Debian canonical placement to 0%.
- **Tradeoffs**: Relies on the dynamic linker issuing the reservation while the opened library descriptor remains the thread's most recent open read-only regular file, falling back harmlessly to `find_free` otherwise.
- **Watch out**: Future glibc versions that drop `MAP_DENYWRITE` on aligned reservations or open another read-only regular file before reserving would silently lose canonical placement and fall back to top-down `find_free`.
- **Source**: 06556564

### D72: Per-`Mm` `EphemeralInos` index accelerates ephemeral store inode sweeps

- **What**: Maintain a reference-counted `EphemeralInos(BTreeMap<u64, u32>)` on `Mm` through `Mm::put_vma`, `Mm::take_vma`, and `Mm::label` for non-FUSE (`v.fill.is_none()`) `is_ephemeral_ino(v.ino)` VMAs to serve ephemeral `maps_ino`/`visit_mapped_inos` queries and `Drop for Mm`'s `EPHEMERAL_CLOSED` check without scanning `self.vmas`, falling back to `self.vmas` when a query includes persistent store inodes.
- **Why**: Unlinked `/dev/shm` sweeps previously scanned every process's full `vmas` map under the global BKL, spending over 20% of scroll `syscall::dispatch` CPU across multi-process workloads such as VS Code.
- **Tradeoffs**: Queries mixing persistent and ephemeral inodes still scan `self.vmas` until persistent candidates are resolved, and `BTreeMap` frees and reallocates its root node when an address space toggles between zero and one ephemeral mapping.
- **Watch out**: Every path mutating `self.vmas`, `v.ino`, or `v.fill` must go through `put_vma`/`take_vma`/`label`, and removing the `v.fill.is_none()` guard would misclassify FUSE VMAs whose daemon-chosen inode numbers fall in `[1 << 61, 1 << 62)`.
- **Source**: 322045e6

### D73: `Render`, `DmaBuf`, and `AlsaPcm` share one `mmap` admission arm

- **What**: Consolidate `FileKind::Render`, `FileKind::DmaBuf`, and `FileKind::AlsaPcm` into a single `mmap` arm in `syscall/mem.rs` with a narrow inner match selecting `(mapping, label, set_mnt)`.
- **Why**: Sharing the outer admission arm removes triplicated permission, flag, and `deny_write` checks across the three device-backed shared mapping kinds.
- **Tradeoffs**: Adds slight nesting for per-variant mapping and label selection to keep access, execute, and grows-down validation synchronized.
- **Watch out**: Preserve `file_mnt = None` for `DmaBuf` while keeping `Some(f.mnt)` for non-pseudo `Render` and `AlsaPcm` mappings.
- **Source**: 9c63d02b

## Superseded

- ~~Adjacent VMAs joined only for display in maps and in fork's commit estimate (D7 in part, rounds 17, 18)~~ → replaced by **D22** in e03c0cc (2026-11-07)
- ~~The kernel grows the stack only at syscall entry and for signal frames (D9 in part, round 22)~~ → replaced by **D22** in e03c0cc (2026-11-07)
- ~~process_mrelease stays `ENOSYS` until earlyoom and oom_score make it worth doing (b141001 in part)~~ → replaced by **D35** in 39ea702 (2026-11-08)
- ~~FUSE mappings copy the whole range into a memfd at mmap (c008749)~~ → replaced by **D40** in 3957a03 (2026-11-09)
- ~~Guest memory, with the page table, software TLB and OOM killer, is one kernel/mm module (D18, cd53f35)~~ → replaced by **D18** in 44a21b7 (2026-11-11)
- ~~Direct unpruned `Mm::map` memop registration in f2690b02~~ → replaced by **D46** in 9b3b6860 (2026-11-21).
- ~~Bypassing `FileMaps` for `bundled_libc` mappings in 6b59a1b4~~ → replaced by **D47** in c8f01dbf (2026-11-21, cross-module predecessor tagged under kernel/mmu and kernel/exec).
- ~~D18 ownership of fork/copy-on-write and host backing in kernel/mm (cd53f35, 44a21b7)~~ → replaced by **D18**, kernel/cow **D1** and kernel/hostmem **D1** in 610d623f (2026-11-22).
- ~~`Mm::can_write` VMA writability pre-check before kernel writes (D34 in part, 5d7b936)~~ → replaced by **D34** in 15347732 (2026-11-23).
- ~~Excluding Files app writes from the shared mapping coherence policy~~ → replaced by **D37** in 523ae8a9 (2026-11-24)
- ~~Deferring restoration of shrunken shared anonymous mappings~~ → replaced by **D53** in 74584914 (2026-11-24)
- ~~Moving a checked set of existing mappings as the normal way to admit a shared store mapping~~ → replaced by **D37** in f495f2cc (2026-11-24)
- ~~Giving each FUSE mmap a separate memfd and refusing writable sharing~~ → replaced by **D40** in b421eac0 (2026-11-24)
- ~~Allowing a private store mapping to rely on stale backing after a split~~ → replaced by **D37** in 68130f74 (2026-11-24)
- ~~Implementing MADV_POPULATE_READ as an advisory WILLNEED request~~ → replaced by **D49** in 20631a25 (2026-11-25)
- ~~Approximating anonymous VMA joining without anonymous page offsets~~ → replaced by **D22** in 9d0ad1b6 (2026-11-26)
- ~~Expiring page watches alone when truncation or FUSE invalidation unmap fails (D59 in part, f2d15cfd)~~ → replaced by **D59** in e9761fd4 (2026-11-26)
- ~~Always creating a fresh anonymous remnant on `MREMAP_DONTUNMAP` (D22 in part, 9d0ad1b6)~~ → replaced by **D60** in d747205b (2026-11-26)
- ~~Unconditional write-trapping for lazy `anon_vma`, single-page `tmpfs` faults, whole-VMA `FilePages` `mprotect` unmaps, and unconditional `MADV_DONTNEED` soft-PTE zapping (D22 and D54 in part, plus cross-module `kernel/mmu` D8 and `kernel/oom` D2; 9d0ad1b6, 11816722, 71790fde, e6e88b55)~~ → replaced by **D62** in b38371ff (2026-11-27)
