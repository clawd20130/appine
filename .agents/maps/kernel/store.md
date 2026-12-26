# kernel/store Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/store.md` for the paired decision history (it still holds the pre-split decisions for `kernel/store-host`).
>
> Verified: 2026-12-17 (full refresh: 17 claims independently verified — 14 confirmed, 2 partial patched, 0 refuted, 1 external_unverifiable; 1 confirmed bug)
>
> Maintained: 2026-12-26 (targeted verification only since the full mapping; latest change: packed per-store `HostWriterState` with cross-connection commit/object/truncation invalidation and `Store::accessed -> Result<bool, Errno>`)

## Responsibilities

`kernel/store` (`core/kernel/src/vfs/store.rs`) backs the guest rootfs (SQLite WAL namespace + decimal-numbered host files under `objects/`) and in-memory tmpfs/memfd trees (`EphemeralStore` + lazy per-connection host dir). It provides persistent and ephemeral namespace and metadata ops (xattrs, POSIX ACLs, inode flags, `btime`/`atime`/`mtime`, detached staging, `O_TMPFILE`, host-memfd `create_memfd`), whole-file regular-file sharing (`share`/`unshare`) with transactional `flock` pinning, atomic savepoints with 5 ms deferred commits, ext4-style power-loss ordering with per-inode durability tracking, lazy background reaping/checkpointing, clean-shutdown fast opens, a two-generation no-BKL metadata cache (`Meta`/`Reader`), and multi-connection DocumentsProvider sharing hooks.

Outside: import/export/validation, host browse API, and `lib.rs` wrappers (`kernel/store-host`), VFS syscalls (`kernel/vfs`), open files (`kernel/files`), file I/O (`kernel/fileio`), mounts (`kernel/mount`), overlayfs (`kernel/overlay`), synthetic filesystems (`kernel/procfs`), BKL/fast syscalls (`kernel/process`), host mapping tracking (`kernel/hostmem`), shrink locking (`kernel/unix`), panic containment (`kernel/bug`), and Android setup/provider (`android/setup`, `android/documents`).

## Key types

- `Store` — `!Sync` SQLite connection (BKL-checked in debug/`borrow-check` builds) holding transaction/savepoint state, flush/reap/rollback queues (`doomed`, `replaced`, `created`, `tx_created`, `fills`, `inline_pending`), per-inode durability history (`dirty_meta_pending`, `meta_commits`, `meta_commits_floor`), sharing/sweep/dirty trackers (`writable_maps`, `host_writers: Arc<HostWriterState>`, `changed_backings`, `pending_release`, `mapped_ephemeral`, `linkable_tmpfiles`, `sweep_bits`, `dirty_objects`/`dirty_all`), `changed_dirs`, `waker`, lazy `reaper` handle, `store_id` (`objects/` dev/ino), `EphemeralStore`, lazy 16-byte `ephemeral_id`, and lazy `ephemeral_dir`.
- `HostWriterState` — per-`store_id` packed `AtomicU64` (`(epoch << 20) | active_writers`), shared across all open `Store` and `vfs::browse` connections via weak registry `HOST_WRITER_STATES` and exposed via `Store::host_writer_state()` (`enter`/`leave` on `host_opened`/`host_closed` and persistent `OvlWritableMapHold`s; `bump` on `Store::commit`/`object_modified` when `active_users() > 1` and on `truncate_host_object`).
- `Meta` — `Arc`-shared state for no-BKL readers and the reaper: `RwLock`-guarded `Cache`, `Commits` header, monotonic `mutations` and `obj_mutations` atomics (`obj_mutations` excludes atime-only `Fill::Atime`), `store_id`, `objects_dir` (`O_PATH`), `Reaper`, separate `fs` fd (for `syncfs` without pinning `lock`'s `flock`), WAL path + `CachedWal` mutex, `durable` watermark (`commit_id + 1`), and bounded `pending_obj_stats` backfill queue (max 4,096) with atomic count mirror.
- `Reader<'a>` — read-locked no-BKL view of `Cache` (`Meta::reader`).
- `Cache` / `CacheGen` / `NegDentries` — `FxHasher` two-generation positive cache (`hot`/`cold`, 65,536 entries each) and negative dentries (`neg_hot`/`neg_cold`, 8,192 each), plus rotation-safe `file_caps`, `acl_inos`, `shared_inos`, `last_relatime` slot, and `users_state` epochs.
- `Commits` — 32-byte shared mmap of `lock[0..32]`: commit counter, packed connection state (low 32 bits active users, high 32 bits open epoch), and uncommitted allocated inode range `(lo, hi)`.
- `EphemeralStore` / `EphemeralInode` / `EphemeralUndo` — in-memory tmpfs/memfd forest (`next_ino` from `1 << 61`), roots, adopted `O_TMPFILE` set, and field-level undo log.
- `Op` / `Fill` — savepoint RAII guard and post-success cache fill queue (max 64).
- `Reaper` / `Reaping` — background object-unlink and WAL-checkpoint coordinator.
- `MappingObject`, `Unshare`, `Stat`, `DirEntry`, `DirListing`/`DirListingIter` (`Arc<[DirEntry]>` wrapper), `FileTime`, `mode`, `inode_flags`, `Ino = u64`, `ROOT = 1`.

## Public entry points

- Lifecycle: `Store::create`, `Store::open(dir, volatile)`, `Store::open_short(dir)`, `Drop`, `guard_with_bkl`, `dbt_cache_dir`.
- Reads: `snapshot`, `lookup`, `name_of`, `stat`, `stat_open`, `with_stat` (crate-internal), `attrs`, `kind`, `flags`, `readlink`, `parent`, `tree_root`, `linked_dir`, `linked_name`, `readdir`, `dentry_count`, `xattr_inos`, `has_file_caps`, `fs_stats`, `is_ephemeral`, `is_ephemeral_ino`, `ephemeral_id`, `Meta::reader` (`Reader::{lookup, kind, attrs, readlink, parent, stat}`).
- Objects and sharing: `open_object`, `open_object_readonly`, `open_object_append`, `open_provider_object`, `can_reuse_readonly_mapping_fd`, `mapping_object`, `truncate`, `truncate_host_object`, `copy_object`, `share`, `try_share`, `held`, `unshare`, `open_unshare`, `finish_unshare`, `abandon_unshare`, `make_private`, `release`, `release_tmpfile`, `host_writer_state`, `host_opened`, `host_closed`, `host_writing`, sweep helpers (`has_sweep_work`, `take_inode_sweep`, `mark_inode_sweep`, `has_pending_release`, `has_pending_release_ino`, `pending_releases`, `defer_ephemeral_release`, `mapped_ephemeral_releases`, `is_linkable_tmpfile`, `has_linkable_tmpfiles`, `linkable_tmpfiles`).
- Changes: `transaction`, `create_ephemeral_dir`, `create_detached_dir`, `remove_detached_dir`, `mkdir`, `create_file`, `create_memfd`, `create_anonymous`, `create_tmpfile`, `symlink`, `mknod`, `link`, `unlink`, `rmdir`, `remove_checked`, `rename`, `is_ancestor`, `set_flags`/`set_flags_open`, `set_mode`, `set_owner`, `set_owner_mode`, `remove_privs`, `set_xattr`, `get_xattr`, `list_xattr`, `remove_xattr`, `touch_ctime`, `set_mtime`, `set_times`, `set_times_open`, `accessed`, `object_modified`.
- Durability and sharing hooks: `commit`, `commit_due`, `set_waker`, `is_metadata_durable`, `Meta::{sync_metadata, sync_all}`, `set_track_changed_dirs`, `take_changed_dirs`, `cache_object_stat`, `retire_document`, `has_retired_documents`, `document_generation`.

## Data flow / lifecycle

### On-disk layout and schema

A store directory contains `meta.db` (SQLite WAL), `objects/`, `lock`, and lazily created `dbt-cache/` (`Store::dbt_cache_dir`, used by `kernel/dbt-cache`, outside guest namespace and object recovery).

Schema (`SCHEMA_VERSION = 2`):
- `inodes` (`ino` PK, `mode`, `uid`, `gid`, `nlink`, `rdev`, `parent` for dirs, `mtime_ns`, `ctime_ns`, `flags`, nullable `btime_ns`/`atime_ns`, nullable cached regular-file `obj_size`/`obj_blocks`, symlink `target`; partial index `inodes_zero_nlink` `WHERE nlink = 0`).
- `dentries` (`WITHOUT ROWID`, PK `(parent, name)`, index `dentries_ino`).
- `xattrs` (`WITHOUT ROWID`, PK `(ino, name)`).
- `detached_roots` (persistent staging trees).
- `shared` (`ino` PK, `object`, nullable `atime_ns` marking held files; index `shared_object`).
- `document_generations` (`generation` PK, `UNIQUE(parent, name)`).

Connections set `synchronous = NORMAL`, `journal_size_limit = 8 MiB`, 10 s busy timeout, and 64-entry statement cache. `ensure_schema` runs after `flock` admission (or under `LOCK_EX` in `create`): rejects `user_version > 2` (`EINVAL`), returns fast if already WAL at version 2, else clears `DURABLE_MARK_OFFSET`, enables WAL if needed, runs `SCHEMA` in `BEGIN IMMEDIATE`, adds missing `atime_ns` (backfilled from `shared.atime_ns`), `btime_ns`, `flags`, `obj_size`, and `obj_blocks`, and sets `user_version = 2`. `Store::create` inserts `ROOT` (ino 1, `0755`, self-parented) and writes boot token + zero durable/tmp-dirty words to `lock[32..84]`.

`lock` layout: `0..32` `Commits` shared mmap; `32..68` (`BOOT_TOKEN_OFFSET`) 36-byte boot token (`/proc/sys/kernel/random/boot_id` or process-local `fill_random`); `68..76` (`DURABLE_MARK_OFFSET`) LE `u64` clean-shutdown mark (`commits + 1`, or 0); `76..84` (`TMP_DIRTY_OFFSET`) LE `u64` non-zero flag when an ephemeral `objects/tmp-*` dir was created.

### Objects, timestamps, and metadata ownership

Persistent regular-file data lives in `objects/<ino>` (or `objects/<shared.object>`), mode `0600`, opened strictly by decimal number relative to `Meta::objects_dir` (`O_PATH`). Non-regular inodes store metadata only.

Unheld regular files store authoritative size, 512-byte `blocks` (preserving holes), `mtime`, and `ctime` on the host object, and for clean unshared files may also cache `(obj_size, obj_blocks, mtime_ns, ctime_ns)` in SQLite `inodes` (trusted only when `sole_users_state()` holds and `atime_ns IS NOT NULL`, with negative SQLite values falling back to host `stat_at`; `Store::stat_open` also serves `persisted_object_stat` for clean sole-user live `nlink > 0`, unheld, private `data.object == ino`, non-ephemeral files before calling `appine_hal::fstat`). Writable opens (`open_object(_, true)`, `open_object_append`, `mapping_object(_, true)`, `open_provider_object`, `host_opened`, `set_object_times`) mark `dirty_objects` and null `obj_size`/`obj_blocks` (committing immediately outside an enclosing tx/snapshot when a cached value was cleared); SQLite metadata mutations (`set_mode`, `set_owner_mode`, `link`, `remove_link`, `touch_ctime`) also null `obj_size`/`obj_blocks` and call `object_changed` -> `touch_object_ctime` on live (`nlink > 0`) unheld objects (`remove_link` skips `touch_object_ctime` when `nlink == 0`), while `hold` and `settle` null `obj_size`/`obj_blocks` without calling `touch_object_ctime` (`settle` calls `set_times_at`). `store_atime` keeps `obj_size`/`obj_blocks`. `cache_object_stat` eagerly populates clean files after `import_tar_gz` and `write_file_owned`; long-lived opens (`reaper_enabled`) lazily backfill clean files from cold `Reader::stat`/`Store::stat` misses via `pending_obj_stats` (flushed in batches of 128 on `stat`/`getdents64` callers, `commit_due`, and `Drop`; never backfilling `dirty_objects` or `open_short`).

Held regular files take size and `blocks` from the shared object and keep all timestamps in SQLite, sampling `filesystem_now()` (touching `objects/.` and reading its ctime) so times stay on the host filesystem clock.

`btime_ns` is initialized at creation to `now_ns()` for dirs/special files and to the new object's host `atime` for regular files (persistent and ephemeral, or `memfd` `open_atime`), preserved across updates/sharing/unsharing; legacy `NULL` rows omit `STATX_BTIME`.

Guest `atime` lives in `inodes.atime_ns` (legacy unshared regular files backfill from host `atime` on first `object()` open). `accessed()` returns `Result<bool, Errno>` reporting whether guest `atime` changed, and skips `NOATIME`. Under `relatime`, persistent reads check `relatime_is_fresh` (sole user, matching `generation` and `users_state`, no host writers, `< 24 h`); on miss, `inode_times` skips host `fstat` for dirs, held files, and clean sole-user live unheld private persistent files (even with an open `&File`), rechecks in a write `statement` when due (`filesystem_now()` if an open `File` is passed, else `now_ns()`), and calls `store_atime(..., structural: false)`. When `!creating` and no `Fill::Row` is pending for `ino`, `store_atime` emits `Fill::Atime(ino, time)` so `Op::drop` updates `atime_ns`/`data.atime` in place in `Cache`, clears `relatime_fresh`, and bumps `Meta::mutations` without evicting the cached row or parent pointer (falling back to `invalidate_ino` if `fills` is full or `creating`).

`inode_flags` supports `IMMUTABLE`, `APPEND`, `NODUMP`, `NOATIME` (inheriting `NODUMP | NOATIME`). `query_row_with_target` decodes POSIX ACLs and reconciles access ACL with `mode` (`acl::apply_mode`); `get_xattr` re-encodes `system.posix_acl_access` from `Stat::access_acl`.

### Ephemeral tmpfs layer, memfds, and origin handles

`create_ephemeral_dir` creates a self-parented root in `EphemeralStore`; ephemeral inodes allocate from `EPHEMERAL_INO_BASE` (`1 << 61`, capped `< 1 << 62` with `ENOSPC`; persistent `new_inode` caps `< 1 << 61`). The first ephemeral regular file created via `create_file` sets `TMP_DIRTY_OFFSET = 1` and lazily creates one per-connection `objects/tmp-<pid>-<seq>/` dir (`ensure_ephemeral_object_dir`); device-only tmpfs mounts (`/dev`) create no host dir. `create_memfd` allocates a host RAM-backed `appine_hal::memfd` paired with an `nlink = 0` `EphemeralInode` (writing neither SQLite nor `<store>/objects/` nor `ephemeral_dir`), falling back to `create_anonymous` only if host `memfd_create` fails.

`is_ephemeral(ino)` matches `[1 << 61, 1 << 62)` (`is_ephemeral_ino`) plus adopted persistent `O_TMPFILE`s (`has_adopted` fast flag + `ephemeral.adopted`). `ephemeral_id()` lazily allocates a 16-byte ID (8 random bytes + 8-byte atomic sequence) for `kernel/overlay` (`OVL\x02`) to validate ephemeral copy-up origins across `Store` lifetimes.

Last unlink of an ephemeral regular file snapshots its `Stat`, queues `RemovedObject` (unlinked on `Op` success), and adds zero-link ephemeral regular files, symlinks, and sockets to `pending_release` for `release()` after live scan. Unlinked ephemeral `nlink = 0` inodes (such as `memfd`s) closed while still mapped are deferred via `defer_ephemeral_release` into `mapped_ephemeral` (without setting `sweep_bits`) and reclaimed on unmap/exit sweeps via `mapped_ephemeral_releases()` -> `release()` -> `reclaim_ephemeral`. `object_changed` skips `mark_dirty_object` when ephemeral and skips `touch_object_ctime` when `nlink == 0`, and `stat()` ignores `ENOENT` on `nlink == 0` ephemeral objects. `remove_detached_dir` purges all `EphemeralInode`s with `node.root == dir` (including already-unlinked entries and removed dirs).

### Shared objects, pinning, and unsharing

`try_share(src, dst)` returns `Ok(false)` (caller copies) if either inode is ephemeral, `dst` is a linkable `O_TMPFILE` or unlinked without an object, or a nonblocking `LOCK_EX` `flock` probe on either backing object hits `EWOULDBLOCK` (`share` maps `false` to `EBUSY`); `src == dst` or non-regular returns `EINVAL`, and `src.nlink == 0` returns `ENOENT`. In one `persistent_transaction`, `try_share` moves an unheld `src`'s host times into SQLite/`shared` (`hold`), preserves `dst`'s `atime` with `mtime = ctime = filesystem_now()`, drops `dst`'s old object (dooming if unused), and marks both held.

`unshare(ino, keep)` is a no-op for ephemeral/unheld files; if `users_of(object) <= 1`, it settles in place (`settle` restores object `atime`/`mtime`, deletes `shared` if `object == ino` else clears `shared.atime_ns`) and returns `Ok(None)`. Else it inserts an `nlink = 0` regular row to number a new empty object and returns `Unshare` (`len = keep.map_or(len, |k| k.min(len))`). Callers copy via `copy_object` (`SEEK_DATA`/`SEEK_HOLE` + `appine_hal::copy_file`, optionally off-BKL) and finish via `finish_unshare` or `abandon_unshare`. `finish_unshare` checks in `persistent_transaction` that `ino` is still held on `from` (`EAGAIN` else), settles onto `to`, dooms `from` if unused, and pushes `ino` to `replaced`; on error it calls `abandon_unshare` only if `to` was committed or the writer lock is still held. `make_private` retries `unshare` -> `copy_object` -> `finish_unshare` on `EAGAIN`.

`mapping_object(ino, writable)` returns `Ok(None)` for `nlink == 0` ephemeral inodes without touching `ephemeral_dir` and opens linked ephemeral objects directly (`reconcile = false`). For persistent inodes, `pin_mapping` returns `EAGAIN` if held, else opens and takes blocking `LOCK_SH` `flock` (serialized against `try_share`); writable pins record `writable_maps` and call `object_modified`. Sole-user fast path (`joined && users_state as u32 == 1 && snapshot_at.is_none()`) reads cached `with_row`, takes `LOCK_SH`, rechecks `users_state == users`, and sets `reconcile = false` only when `users == Commits::FIRST_USER` and `changed_backings` is `Some` excluding `ino`; otherwise falls back to a `transaction` reading `query_row` with `reconcile = true`.

`open_object(_, true)`, `open_object_append`, and `truncate` (which also wraps `file.set_len` in `display::with_shm_shrink_lock`) call `make_private` first. `open_provider_object` unshares if held (`keep = Some(0)` if truncating), opens and `LOCK_SH`-flocks the object, clears file capabilities (`remove_privs(ino, true, true)`), and clears `obj_size`/`obj_blocks` in one tx. Process-wide `HOST_WRITERS` (`HOST_WRITERS_COUNT` fast atomic) tracks `(store_id, object, path)` between `host_opened` and `host_closed`; `host_writing` blocks sharing, and any active writer on `store_id` disables `ObjectStat`/`relatime_fresh` caching.

### Namespace operations and unnamed files

Persistent `new_inode` allocates `max(max(inodes.ino), coalesce(max(shared.ino), 0)) + 1` and records `[lo, hi]` in `Commits::fresh()`; reused numbers truncate leftover objects (`O_TRUNC`). `link` rejects dirs (`EPERM`), cross-layer/cross-tmpfs-root (`EXDEV`), existing names (`EEXIST`), and `nlink == 0` (`ENOENT`) except the first link of a linkable `O_TMPFILE`. Linking a persistent linkable `O_TMPFILE` into an ephemeral dir runs `adopt_tmpfile`: copies xattrs into `EphemeralInode`, reserves `(ino, ino)` in `shared`, deletes `inodes`/`xattrs`, sets `in_main_objects = true`, and commits before discarding `EphemeralUndo`.

`unlink`/`rmdir` delegate to `remove_checked`, running caller checks inside the removal tx; when `!defers()`, it invalidates affected cache entries and reads `query_row` directly in `remove_link` to see concurrent peer commits. Last unlink of a persistent unheld regular file sets `nlink = 0` and dooms its object (`drop_object`). A deleted held file keeps its `shared` row in `pending_release` (`SWEEP_PENDING_RELEASE` presence bit + `SWEEP_INODE_DIRTY` edge bit) until `release()` once unreferenced (or boot). `rmdir` leaves `nlink = 0` rows until boot.

`create_anonymous` calls `create_tmpfile(..., false, None)`. `create_tmpfile` allocates a persistent `nlink = 0` regular inode with optional default ACL inheritance: non-linkable (`O_EXCL`/fallback anonymous) unlinks its object immediately and inserts into `writable_maps`; linkable tracks `linkable_tmpfiles` (`tmpfile_undo`, `SWEEP_LINKABLE_TMPFILES` presence bit + `SWEEP_INODE_DIRTY` edge bit) until linked once or `release_tmpfile`. `Store::has_sweep_work()` checks `SWEEP_INODE_DIRTY` (cleared by `take_inode_sweep()` or when both presence bits clear), while presence bit transitions maintain `tl_sweep::EVICTABLE_INODES` (released in `Store::drop`). Errors map SQLite failures to `EIO` and return standard errnos (`EEXIST`, `ENOTDIR`, `ENOENT`, `EISDIR`, `EBUSY`, `ENOTEMPTY`, `EINVAL`, `EXDEV`, `ENODATA`, `ENOSPC`).

### Transactions, savepoints, and deferred commits

`transaction` sets `lazy_savepoint = true`: pure-tmpfs ops record only `EphemeralUndo` without touching SQLite; first persistent access calls `materialize_savepoint()` (`BEGIN IMMEDIATE` + `SAVEPOINT op`). `persistent_transaction` acquires both eagerly; `statement` omits the savepoint. Nested ops join the outer `Op`. On success, `Op` executes `RELEASE op`, appends `created` to `tx_created`, unlinks `RemovedObject`s, and inserts `fills` (max 64) into `Cache` if generation matches; mixed persistent+ephemeral ops clear `fills` and `commit()` immediately before dropping `EphemeralUndo`. On error/unwind, `Op::drop` reverts `meta_undo`, undoes `EphemeralUndo`, and rolls back the savepoint (truncating `doomed`/`replaced`/`tmpfile_undo`, unlinking `created`), escalating to `rollback_pending` if SQLite aborted to autocommit.

Deferred commits stay open up to `COMMIT_DELAY` (5 ms), waking the timer thread via `waker` when `defers()` (`active_users <= 1`). Commits run immediately when overdue, when `!defers()`, or on explicit `commit()` — except inside `snapshot`, which commits/rolls back on exit. `commit()` skips bumping the shared commit counter if no SQLite changes, doomed objects, or replaced files occurred (still checking `ensure_reaper()` and `reap_inline()`). Changed commits flush `replaced`, execute `COMMIT`, clear `tx_created`/`tmpfile_undo`/`Commits::fresh()`, bump word 0, record `dirty_meta_pending` into `meta_commits` (pruning/capping at 65,536), update/clear `Cache`, and pass `doomed` to `reap_later`. On failed `COMMIT`, `rollback_pending` unlinks `tx_created` (reacquiring `BEGIN IMMEDIATE` and checking `object_number_in_use` if SQLite already rolled back, truncating `lock` to `BOOT_TOKEN_OFFSET` on cleanup failure), rolls back SQLite if active, clears `doomed`/`replaced`/cache/`dirty_meta_pending`, sets `changed_backings = None`, advances `meta_commits_floor`, and rolls back `tmpfile_undo`.

### Power-loss ordering and per-inode durability

Commits write WAL frames without syncing (`synchronous = NORMAL`), matching ext4 `data=ordered` / `auto_da_alloc`:
- `is_metadata_durable(ino, data_only)` returns `true` for ephemeral inodes, `false` when `!defers()` or a pending dirty entry matches `structural || !data_only`, else `meta.durable > needed.max(meta_commits_floor)` (`structural` commit for `fdatasync`, all-metadata commit including implicit atime for `fsync`). On `false`, caller commits under BKL and runs `Meta::sync_metadata()` off-BKL. `sync`/`syncfs` commit then call `Meta::sync_all()` (`syncfs`).
- `Meta::sync_metadata` coalesces lock-free when `active_users <= 1 && durable > commits.get()`, rechecking under `wal_sync` mutex; `sync_wal` caches `CachedWal { file, dev, ino }`, re-stats `meta.db-wal` for replacement, skips `sync_data` if absent, drops cached fd on error, advances `durable` (`fetch_max(target + 1)`), and wakes reaper retries.
- `flush_replaced` runs before `COMMIT`: deduplicates `replaced` regular files (persistent replacing renames excluding exchanges/symlinks, plus `finish_unshare`) and runs `sync_file_range(WRITE)` + `fdatasync` per file for `<= 16` files (`FLUSH_EACH`) or one `syncfs` above 16 (logging errors).
- Doomed objects unlink only after `Meta::sync_metadata()` succeeds.

### Reaper and checkpoints

Long-lived opens (`Store::open`) register `wal_hook` and spawn `objects-reaper` lazily on first queued deletion or checkpoint demand. `Store::open_short` skips the reaper and `prefetch_meta_db`, keeps SQLite auto-checkpoint, and reaps inline (`reap_inline`). Thread-spawn failure restores `wal_autocheckpoint = 1000` and falls back to `inline_pending`. Failed WAL syncs requeue objects with exponential backoff (`50 ms`..`1 s`), woken early by external `sync_metadata`/`sync_all`; shutdown bypasses backoff and exits without unlinking if the final sync fails.

`remove_object` fast-paths `unlink_at` under `mm::try_enter_fast_unlink()` when no `WRITABLY_SHARED` host inode is tracked; else pins with `O_PATH | O_NOFOLLOW`, stats `(dev, ino)`, unlinks, and calls `mm::forget_writably_shared` before dropping the pin. `wal_hook` triggers background `PRAGMA wal_checkpoint(PASSIVE)` (reaper's lazy second connection) every 1,000 WAL pages (`CHECKPOINT_PAGES`) and after 100 ms quiet (`CHECKPOINT_QUIET`) while `pages >= 1000 && pages > backfilled`, checkpointing inline at 10,000 pages (`INLINE_CHECKPOINT_PAGES`). Checkpoints still run during reap backoff.

### Opening, locking, and boot cleanup

`Store::create` takes blocking `LOCK_EX`, checks `meta.db` absent (`EEXIST`), clears `DURABLE_MARK_OFFSET`, initializes schema and `ROOT`, then calls `join_and_downgrade()`. `Store::open`/`open_short` checks `meta.db` exists (`ENOENT`), connects, and runs `finish_open`: tries nonblocking `LOCK_EX`; on `EWOULDBLOCK`, takes blocking `LOCK_SH`. If `active_users() > 0`, calls `join()`, waits out any prior deferred tx (`BEGIN IMMEDIATE; COMMIT`) when pre-join count was `> 0`, runs `ensure_schema`, and returns. On `active_users() == 0`, unlocks, yields/backs off (`100 us`..`2 ms`), and retries `LOCK_EX`. `Store::open` spawns best-effort `store-warmup` `POSIX_FADV_WILLNEED` readahead on `meta.db` (`64 KiB..=32 MiB`) right after `finish_open`.

Under `LOCK_EX` (`finish_exclusive_open`):
- Resets `Commits` word 1 and runs `ensure_schema()`.
- Reads `lock[32..84]`. On absent/mismatched boot token, clears `DURABLE_MARK_OFFSET` and runs `recover_objects()` (removes `objects/tmp-*`, compares decimal files against live regular/shared SQLite objects, syncing WAL before unlinking each dead object). Else if `ephemeral_dirty`, runs `remove_ephemeral_dirs()`.
- Runs `remove_lost_objects()` over `Commits::fresh()` `(lo..=hi)` and zeroes it.
- Sets `clear_cached_stats = !(matched || (n >= 44 && durable_mark == commits + 1))` (unclean reboots clear persisted `obj_size`/`obj_blocks`; same-boot restarts and clean reboots preserve them), then runs a read `snapshot` probing nonempty `volatile` dirs, `doomed`, `detached_roots`, zero-link inodes outside `shared.object`, `shared` rows with missing/`nlink = 0` inodes, and (if `clear_cached_stats`) any non-null `obj_size`.
- Clean fast path: if `!migrated && !cleanup && matched && !lost && n >= 44 && durable_mark == commits + 1`, marks `meta.durable`, zeroes `TMP_DIRTY_OFFSET` if set, and calls `join_and_downgrade()` with zero SQLite writes and zero WAL sync.
- Cleanup path: one `persistent_transaction` empties `volatile` dirs, removes `detached_roots`, clears `obj_size`/`obj_blocks` if `clear_cached_stats`, runs `remove_orphans()` (deletes dead `shared` rows, collects orphan regular and unused shared objects, deletes zero-link non-shared-object rows/xattrs, drains `doomed`), truncating `lock` to `BOOT_TOKEN_OFFSET` if `to_unlink` is nonempty; commits; clears `pending_release`; calls `Meta::sync_metadata()`; unlinks `to_unlink` under `LOCK_EX`; writes `(token, commits + 1, 0)` to `lock[32..84]` if token exists; calls `join_and_downgrade()`.

`Store::drop` flushes `pending_obj_stats`, commits, joins reaper (or `reap_inline`), unlinks live ephemeral regular objects and removes `ephemeral_dir`, unlinks adopted objects, leaves `Commits`, and if sole user with `lock_marked_dirty || created` tries nonblocking `LOCK_EX` upgrade (rechecking `users_state == users - 1` and boot token) to restore `DURABLE_MARK_OFFSET` (when committed, durable, and `inline_pending` empty) and zero `TMP_DIRTY_OFFSET` (when `ephemeral_dir` removed and sole epoch or `remove_ephemeral_dirs()` ok), then unlocks `lock`.

### Metadata cache and lock-free reads

`Cache` rotates `hot` into `cold` at 65,536 positive entries (listings weigh `len + 1`) and `neg_hot` into `neg_cold` at 8,192 negative entries; `file_caps`, `acl_inos`, and `shared_inos` survive rotation (invalidated by `touch_file_caps`, `touch_acl_inos`, `touch_shared_inos`). `Store::update` drops evicted/cleared tables outside `Meta::lock.write()`. `Cache::lookup` checks `hot`, `cold`, `neg_hot`, `neg_cold`, then binary-searches cached sorted `listings` (`ORDER BY d.name` on `BLOB`, asserted sorted in `insert_listing`) for both positive and negative hits.

Outside write txs, `with_row` uses `acl_inos`/`shared_inos` to run single-table `query_plain_row` on `inodes` for plain inodes; both `query_plain_row` and `query_row_with_target` populate `Cache::parents` for dirs alongside `(Stat, Data)` and symlink `target` in one update (`insert_row_with_target`). `Store::readdir` returns shared `DirListing` (`Arc<[DirEntry]>`) and prefills up to `READDIR_PREFILL_MAX` (8,192) plain child rows, symlink targets, and `S_IFDIR` child `parents`/`names` entries in one batch (`insert_listing_with_rows`).

`ObjectStat` and `relatime_fresh` require `active_users <= 1`, matching `users_state`, no `HOST_WRITERS` on `store_id`, and no `writable_maps` mark (`relatime_fresh` also requires `atime > mtime && atime > ctime`). Held files cache immutable `(size, blocks)` in `held_sizes`. Reads check `cache_generation()`, clearing on commit-counter change; misses inside `snapshot` lazily start one read tx (`BEGIN`) and fill only if `may_fill` holds.

No-BKL threads use `Meta::reader()` (read lock; `None` if stale). `Reader::stat` serves persisted `obj_stat` when `sole_users_state()` holds, then checks RAM `object_stats`; on a miss, `Reader` snapshots `(Stat, Data)`, `generation`, `mutations`, and `obj_mutations` (`Acquire`), drops the read lock before `stat_at`, returns `None` (BKL fallback) if `commits` or `mutations` (`SeqCst`) moved, and otherwise queues a non-blocking `PendingObjStat` for BKL drain into RAM `object_stats` (dirty-in-session) or SQLite + in-place `Data::obj_stat` (clean).

### Sharing the store and provider hooks

`Commits` counts open `Store` connections across a process/machine; while `active_users > 1`, write deferral, `is_metadata_durable` skips, `sync_metadata` coalescing, `ObjectStat`/`relatime_fresh` caching, and sole-user `pin_mapping` are disabled. `document_generations` (`retire_document`, `has_retired_documents`, `document_generation`) and provider object hooks (`open_provider_object`, `truncate_host_object`, `host_opened`, `host_closed`) serve `kernel/store-host` for `browse_changing` change replay. `set_track_changed_dirs(track)` toggles changed-directory recording (disabling clears buffered dirs); `take_changed_dirs()` enables tracking on first call and drains up to 256 persistent modified dir inodes (including rolled-back ops).

## Dependencies (inbound / outbound)

### Inbound

- `kernel/store-host`: `Store::{create, open_short, transaction, snapshot, dentry_count, xattr_inos, open_object_readonly, cache_object_stat}`, provider/detached/generation hooks, and namespace/xattr ops.
- `kernel/vfs`, `kernel/files`, `kernel/fileio`, `kernel/mount` (`volatile` list), `kernel/overlay` (`ephemeral_id`, `copy_object`, sharing), `kernel/process` (`syscall::fast`, BKL, `Machine::{sync, trim_memory, set_track_changed_dirs, take_changed_dirs}` where `trim_memory` calls `vfs.trim()` + `sync()` / `Store::commit()`), `kernel/boot` (`Machine::start_kernel` wiring `waker`, `guard_with_bkl`, `dbt_cache_dir` for `kernel/dbt-cache`, and teardown), `kernel/time` (`timers` calling `commit_due`), `kernel/inotify` (`Ino`), `kernel/xattr` (`touch_ctime`, xattrs), and `hosts/android` (`Store`/`Stat`).

### Outbound

- `rusqlite` (bundled SQLite WAL hook/checkpoints), `appine_hal` (memfd/file/dir/time/flock/mmap/sync/copy/statvfs/fadvise/random), `kernel/xattr` (`vfs::acl`), `kernel/cred` (`XATTR_NAME_CAPS`), `kernel/process` (`kernel::bkl_holder`, `machine::truncate_host_object`), `kernel/hostmem` (`mm::{try_enter_fast_unlink, forget_writably_shared}`), `kernel/unix` (`display::with_shm_shrink_lock`), and `kernel/signal` (`debug::log`).

## Invariants and gotchas

- Commit counter ordering: bumped strictly after `COMMIT` succeeds; `Cache` staleness and `sync_metadata`/reaper durability depend on it.
- BKL ownership: a kernel's `Store` may only be used under its BKL (asserted in debug/`borrow-check` builds); no-BKL threads must use `Meta::reader()`.
- Number-addressed objects: objects are opened strictly by decimal inode number relative to an open directory fd, never by guest path.
- Exclusive boot cleanup before reuse: boot cleanup drains `doomed`, clears the boot token when unlinking, syncs the WAL, and unlinks collected objects under `LOCK_EX` so reused numbers cannot race reaper unlinks.
- Durability mark discipline: first persistent write zeroes `DURABLE_MARK_OFFSET`; `Store::drop` attempts nonblocking `LOCK_EX` upgrade only when the sole departing joined user has `lock_marked_dirty || created`, restoring `DURABLE_MARK_OFFSET` only after verifying `users_state == users - 1`, matching boot token, `commit.is_ok()`, `durable > commits`, and empty `inline_pending`.
- Independent lock descriptors: `Commits`'s mmap and `Meta::fs` use separate `lock` fds so a surviving `Meta` cannot retain `Store::lock`'s `flock`; `Drop` unlocks explicitly, and joining before `LOCK_EX` -> `LOCK_SH` downgrade plus retrying on zero users prevent bypassing failed recovery.
- Shared-object invariants: with `>= 2` rows on one object, all are held and none may write in place; `shared` never duplicates a plain file, and a plain file's object is never shared. Boot keeps zero-link rows referenced by `shared.object`; `new_inode` checks `max(shared.ino)` (also reserving adopted `O_TMPFILE`s).
- Host-mutation invalidation: non-SQLite host mutations must call `object_modified` (and `Meta::note_mutation` beforehand when `Reader::stat` could race) and update `changed_backings`.
- Deferral and crash degradation: a leaked `active_users` count disables write deferral and `ObjectStat`/`relatime_fresh` caching until next exclusive open; a failed `COMMIT` loses all deferred ops already reported as successful.
- Unreclaimed ephemeral inodes: removed ephemeral dirs and unlinked ephemeral FIFOs/device nodes set `nlink = 0` without queuing `pending_release`, retaining their `EphemeralInode` until `remove_detached_dir` or `Store::drop`; `create_memfd` `nlink = 0` inodes live in `mapped_ephemeral` when closed while mapped and never touch `ephemeral_dir`.
- Stale listing permissions: `chmod`/`chown` do not invalidate cached `listings`, so `DirEntry::mode` permission bits may be stale (callers inspect only `S_IFMT`).
- Provider writer leak: an unreported `host_opened` close leaves `HOST_WRITERS` populated, blocking sharing on that object and `ObjectStat`/`relatime_fresh` caching on that store until process exit.

## Confirmed bugs / technical debt

- Whole-file sharing: the first modification to a shared regular file copies its entire kept contents rather than copying only modified extents (unlike btrfs/XFS).

## Open questions

None.

## To verify

- Crash tests (`tests/crash`) cover ext4 hosts only; whether a durable WAL commit implies durable `objects/` dentries on f2fs (common on Android) is unverified.
