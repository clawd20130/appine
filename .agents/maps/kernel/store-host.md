# kernel/store-host Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/kernel/store-host.md` for the paired decision history (decisions from before the split are D9, D18, D21, D33, and the host-wrapper/import/browse parts of D10, D13, D17, D19, D25 and D32 in `.agents/decisions/kernel/store.md`).
>
> Verified: 2026-12-12 (15 adversarial claims across import, backup export/validation, browse, lib.rs wrappers, and split boundary: 15 confirmed, 0 partial, 0 refuted, 0 external_unverifiable; 1 confirmed bug)
>
> Maintained: 2026-12-12 (targeted verification only since the full mapping; latest change: prefetch store.xattr_inos() once in export_tar_gz snapshot to skip collect_xattrs on xattr-free inodes)

## Responsibilities

`kernel/store-host` owns host-side operations on the rootfs inode store without a running guest kernel: cancellable `.tar.gz` rootfs import with PAX xattr/ACL/capability filtering, write-free streaming PAX `.tar.gz` backup export, pre-activation backup validation, the host browse API backing Android's `DocumentsProvider`, and the crate-root host wrappers (`bug::host_call` containment, short-lived store sessions, config-file I/O, `syncfs`, and post-commit guest change replay).

Root: `core/kernel/src/vfs/{import,export,browse}.rs` and the host wrappers in `core/kernel/src/lib.rs` (`import_rootfs`, `import_rootfs_reader`, `export_rootfs`, `validate_backup_store`, `sync_store`, `with_store`, `write_file_in`, `read_file_in`, `write_file`, `read_file`, `browse`, `browse_changing`).

Outside: SQLite schema, objects, transactions, CoW sharing, locking, boot cleanup, metadata cache, and provider/generation hooks (`kernel/store`); config-file helpers (`write_file_owned`, `read_file`, `open_config_file`) and `dev::ensure_dev_nodes` (`kernel/vfs`); `machine::{store_changed, truncate_host_object, take_changed_dirs}` (`kernel/process`); inotify `host_change` (`kernel/inotify`); fd rehoming (`kernel/fileio`); `bug::host_call` (`kernel/bug`); JNI and host callers (`android/native`, `android/setup`, `android/documents`, `android/file-import`, `harness/cli`).

## Key types

- `import::ImportReport` — counts of imported `dirs`, `files`, `symlinks`, `hardlinks`, `nodes` (devices/FIFOs).
- `export::ExportReport` — export summary (`entries`, compressed `bytes`).
- `export::BackupDistro` — `Alpine` (`"alpine"`) | `Debian` (`"debian"`).
- `export::BackupValidationError` — `UnsupportedDistro` | `WrongArchitecture` | `InvalidArchive` | `Io(Errno)`.
- `browse::Entry` — listing entry (`name`, symlink-followed `stat: Stat`).
- `browse::Change` — host mutation record replayed via `machine::store_changed`: `Created { dir, name, is_dir }`, `Removed { dir, name, ino, is_dir }`, `Moved { from, to, ino, is_dir }`, `Opened { ino, parent, truncated, unshared }`, `Unshared(Ino)`, `Written { ino, parent }`.

## Public entry points

- `lib.rs` wrappers: `import_rootfs`, `import_rootfs_reader`, `export_rootfs`, `validate_backup_store`, `sync_store`, `with_store`, `write_file_in`, `read_file_in`, `write_file`, `read_file`, `browse`, `browse_changing`; re-exports `BackupDistro`, `BackupValidationError`, `ExportReport`.
- `vfs::import`: `import_tar_gz`, `import_tar_gz_cancellable`, `vfs`-internal `stream_io_err`.
- `vfs::export`: `export_tar_gz`, `validate_imported_store`.
- `vfs::browse`: `stat`, `list`, `open`, `looks_like_text`, `is_text`, `search`, `create`, `import_file`, `remove`, `rename`, `move_to`, `open_write`, `written`, `dir_path`, `encode_path`, `decode_path`, `resolve`, `document_generations`.

## Data flow / lifecycle

### Rootfs import

- `import_rootfs` (tarball path) and `import_rootfs_reader` (`impl Read`) run inside `bug::host_call` (panic -> `EIO`), call `Store::create` (`EEXIST` if initialized), and run `import_tar_gz_cancellable` (over `BufReader`) + `vfs::dev::ensure_dev_nodes` in one `Store::transaction` so any error or `ECANCELED` rolls back SQLite and unlinks created objects. Callers follow with `sync_store` (`syncfs`).
- `import_tar_gz` delegates to `import_tar_gz_cancellable` with an unset `AtomicBool` and no-op callback. Inside one `store.transaction`:
  - `CountingReader` checks `cancel` on every `read` (`ECANCELED`) and reports compressed bytes at least every `256 KiB` (`PROGRESS_BYTES`) before `GzDecoder` -> `tar::Archive`.
  - `components()` drops leading `/`, empty parts, and `.`, rejecting `..` (`EINVAL`); paths stay inside SQLite. Headers preserve `mode & 0o7777`, `uid`/`gid` (`u32`), whole-second `mtime * 1e9`, and PAX `SCHILY.xattr.*`.
  - Empty normalized paths (`./`, `/`) update `ROOT` (`set_owner_mode`, `S_IFDIR` xattrs, deferred mtime) without incrementing `report.dirs`. `ensure_dir` creates missing parents (`0o755`, root, incrementing `report.dirs`, no symlink following, `ENOTDIR` on non-dir).
  - Directories: existing entries must be `S_IFDIR` (`ENOTDIR` on dir-over-non-dir collision); missing ones increment `report.dirs` and `mkdir`. All apply `set_owner_mode`, xattrs, and defer `set_mtime` in `dir_times` until last so child creation does not clobber dir mtimes.
  - Non-directories: existing names fail with `EEXIST`. Regular files (`report.files`) stream in `64 KiB` (`COPY_BUF_SIZE`) cancel-checked chunks (retrying `EINTR`), apply xattrs, call `set_times_open`, and call `cache_object_stat`. Symlinks (`report.symlinks`, `EINVAL` if missing target) and devices/FIFOs (`report.nodes`, Linux `encode_rdev` defaulting missing major/minor to 0) apply xattrs and `set_mtime`. Hardlinks (`report.hardlinks`) resolve target from `ROOT` without following symlinks (`ENOENT` if missing), call `store.link` (keeping target metadata, ignoring link entry header/xattrs), and queue target `ino` in `hardlinked_inos`. Unknown entry types are skipped.
  - At EOF: rechecks `cancel`, drains `GzDecoder` to `io::sink()` to verify gzip CRC32/ISIZE, emits `finish_progress()`, deduplicates `hardlinked_inos` and refreshes `cache_object_stat` on each regular target (`open_object(ino, false)`, since `link` bumps ctime and clears `obj_size`), then applies `dir_times`.
- `filter_xattr`: drops names `> 255` B, NUL in name, values `> 65536` B, and empty suffixes; accepts `security.*` (`security.capability` validated via `FileCaps::valid_xattr`), `trusted.*`, `user.*` on `S_IFREG | S_IFDIR`, valid extended `system.posix_acl_access` on non-symlinks (re-encoded), and valid `system.posix_acl_default` on `S_IFDIR` (re-encoded); skips all others.
- `stream_io_err` (shared with `export.rs`): maps `cancel`/raw `ECANCELED` -> `ECANCELED`, raw `ENOSPC`/`StorageFull` -> `ENOSPC`, else logs via `debug::log` and returns `EIO`.

### Streaming backup export

- `export_rootfs` runs in `bug::host_call`, opens `Store::open_short`, and calls `export_tar_gz` inside one `store.snapshot` (zero SQLite writes, preserving clean-shutdown marks):
  - Estimates `total_entries = store.dentry_count()?.saturating_add(1)`, prefetches `store.xattr_inos()?` (`SELECT DISTINCT ino FROM xattrs`) once into `Exporter::xattr_inos` so `xattrs_for` skips `collect_xattrs` for xattr-free inodes, and chains `tar::Builder` over `GzEncoder` (level 3) over `CountingWriter`. Emits `./` (`ROOT`) first, then walks reachable persistent `dentries` depth-first (`store.readdir`, `ORDER BY name`).
  - Exclusions: skips `/etc/appine/browser` (when `S_IFREG`) and all `S_IFSOCK` nodes (still calling `advance_entry` without incrementing `written_entries`). Emits directory nodes without recursing into `/run`, `/dev/shm`, `/tmp`, or `/var/cache/apk`. For `/var/cache/apt/archives`, emits the dir and empty `partial/` if present as `S_IFDIR`; keeps `/var/cache/appine/` intact.
  - Non-directories: tracks `nlink > 1` inodes in `hardlinks`, emitting secondary hits as `EntryType::Link` to the first path (no xattrs/payload). Regular files open via `open_object_readonly` (no legacy `atime_ns` backfill), stat via `stat_open`, and stream in `<= 64 KiB` cancel-checked chunks (`EIO` if shorter than `st.size`); CoW `shared` files serialize as ordinary files. Symlinks use `readlink`; FIFOs/char/block emit matching types (`decode_rdev` for char/block).
  - Ustar & PAX: `new_ustar()` stores `mode & 0o7777` and whole-second mtime (`mtime_ns <= 0` -> `0`). Prepends `PaxHeaders.0/entry` (`XHeader`) when `path`/`link_target` is `> 99` B, non-ASCII, or rejected by ustar (using sanitized `fallback_ustar_name` or `"pax"`), `uid`/`gid > 0o777_7777` or `size`/`mtime > 0o777_7777_7777` (zeroing ustar), or any xattr from `list_xattr`/`get_xattr` (ignoring `ENODATA`) is emitted as `SCHILY.xattr.*`.
  - Progress & report: `ProgressTracker` reports `(done.min(total), total, bytes)` at most every `50` entries or `256 KiB` compressed bytes, checks `cancel` before finishing, flushes tar/gzip/writer, and emits `(total, total, final_bytes)` (`total = initial_total.max(done)`). `ExportReport::entries` returns `Exporter::written_entries`, incremented only when a non-PAX entry is appended to `tar::Builder`.

### Backup store validation

- `validate_backup_store` runs in `bug::host_call` (panic -> `BackupValidationError::Io(EIO)`), opens `Store::open_short`, and calls `validate_imported_store` in one `store.snapshot`:
  1. `/etc/alpine-release` -> `Alpine`, else `/etc/debian_version` -> `Debian`, else `UnsupportedDistro` (`browse::resolve` + `S_IFREG`; Alpine wins if both exist).
  2. `/etc/passwd` must resolve to `S_IFREG` (`InvalidArchive` else).
  3. `/bin/sh` (`browse::resolve`, `<= 40` symlinks) must be `S_IFREG` with `mode & 0o111 != 0`, opened via `open_object_readonly`, reading `<= 256` B: `#!` recurses up to `4` hops (`MAX_SHEBANG_DEPTH`, `depth >= 4` -> `InvalidArchive`), requiring an absolute `/` first token before `\n`/`\r`/NUL; else requires `\x7fELF`, `len >= 20` (`InvalidArchive` else), and `ELFCLASS64` (`2`), `ELFDATA2LSB` (`1`), LE `EM_AARCH64` (`183`) (`WrongArchitecture` else).
  - Store/host I/O errors outside `ENOENT`/`ENOTDIR`/`ELOOP` return `BackupValidationError::Io`.

### Host browse reads and path encoding

- `browse` views persistent store dentries directly, ignoring mounts and guest permissions. `resolve`/`walk`/`walk_with` follow all symlinks (`MAX_LINKS = 40`, else `ELOOP`), drop empty parts and `.`, and keep `..` at `ROOT`.
- Only `S_IFDIR` and `S_IFREG` are shown: `stat` returns `ENOENT` for special/broken entries; `list` requires `S_IFDIR` (`ENOTDIR` else), follows symlink children via `dir/name`, and drops broken/special entries; `open` returns `open_object(ino, false)` (`EISDIR` for dir, `ENOENT` else).
- `looks_like_text` reads `<= 4096` B (`SNIFF_BYTES`) via `open` (`false` on dirs/errors) and calls `is_text(&head[..n], n < 4096)`: no NUL and valid UTF-8, allowing a cut trailing codepoint when `whole == false` (empty files are text; Latin-1 is not).
- `search(store, dir, query, limit, budget)` runs case-insensitive UTF-8-lossy substring BFS from `resolve(dir)`, enqueueing only `S_IFDIR` dentries (skipping symlinked dirs), stopping when inspected dentries exceed `budget` or matches hit `limit`, and filtering via `stat` (matching symlinks to dirs/regular files are included).
- `dir_path` climbs `parent`/`name_of` to `ROOT` (`ENOENT` on self-parented non-`ROOT`, deleted dir, or depth `> 4096`). `encode_path` keeps valid non-control UTF-8 except `%` and `%XX`-escapes `%`, `char::is_control()`, and invalid UTF-8 bytes; `decode_path` decodes ASCII-hex `%XX` and keeps malformed `%` literal.
- `document_generations` snapshots once (all-zero fast path if `!has_retired_documents()`), taking the max `document_generation(dir, name)` across all walked components including intermediate symlinks and targets (`ENOENT`/`ENOTDIR`/`ELOOP` return the max seen so far).

### Host browse mutations and write confinement

- Write boundary (`top_of`): requires `top` starting with `/` without NUL (`EACCES` else), walks `top` (non-dir `ENOTDIR`), and allows canonical paths under `/root`, `/home/<user>` (`len >= 2`), or a custom home from `/etc/passwd` (`vfs::open_config_file`, no symlinks; 7 colon fields, UID `>= 1000`, non-empty shell outside `{/sbin/nologin, /usr/sbin/nologin, /bin/false, /usr/bin/false, /sbin/false}`, walked to a non-empty prefix of `real`). `/` and the 18 protected top-level trees (`bin`, `sbin`, `usr`, `lib`, `lib64`, `etc`, `proc`, `sys`, `dev`, `run`, `boot`, `var`, `tmp`, `opt`, `srv`, `mnt`, `media`, `lost+found`) return `EACCES`.
- Checks: `check_name` rejects empty, `.`, `..`, `/`, NUL (`EINVAL`) and `> 255` B (`ENAMETOOLONG`). `dir_in` confines a followed dir to `top`; `entry_in` confines the parent without following the leaf, rejecting `/` and `top` (`EACCES`) and trailing `..` (`EINVAL`). Guest permissions are skipped and setuid/setgid kept.
- `create` validates `dir_in` in a tx, creates `0o755` dir or `0o644` file owned by `(uid, gid)`, numbering collisions ` (1)`..` (100)` (`MAX_NAME_SUFFIX`, keeping `.ext` when last `.` index `> 0`, suffixing dirs/leading-dot-only names; `ENAMETOOLONG` if `> 255` B, `EEXIST` past 100), and emits `Change::Created`.
- `import_file` stages in tx 1 (`top_of(home)`, `create_detached_dir(0o700)` + `data` `0o644`) and commits before `fill(&file)` + `file.sync_all()`, then in tx 2 re-checks `top_of(home)` (`ESTALE` if inode changed, `EACCES` if revoked), publishes via `with_available_name` + `rename(noreplace)`, removes staging, commits, and emits `Created`, `Opened`, `Written` (errors clean staging best-effort; crashes leave it for boot).
- `remove` deletes trees post-order in a tx (unlinking symlinks as links), calls `retire_document(dir, &name)`, and emits `Change::Removed` inside-first. `rename` no-ops on `name == new_name`; otherwise `rename` and `move_to` call `moved` (`rename(noreplace)`, `EEXIST` on overwrite, `EINVAL` dir into itself, retiring source on `from != to`, emitting `Change::Moved`).
- `open_write` validates `writable_file` (followed `S_IFREG` inside `top`; `EISDIR`/`ENOENT` else) and calls `open_provider_object(ino, truncate, append)` in a tx (unsharing, flocking, clearing file caps), then outside calls `truncate_host_object` if `truncate` and `host_opened(ino, path)`. Post-tx errors still emit `Change::Unshared(ino)` if unshared; success emits `Change::Opened`. `written` calls `host_closed(path)` unconditionally before re-validating `writable_file` in a `snapshot` and emitting `Change::Written`.

### Host wrappers and change replay

- `with_store`, `write_file`, `read_file`, `browse`, `browse_changing` open `Store::open_short` in `bug::host_call` (panic -> `EIO`); `write_file_in`, `read_file_in` reuse an open `&Store` in `bug::host_call`. `sync_store` omits `bug::host_call` and calls `appine_hal::syncfs` on the dir fd.
- `write_file`/`write_file_in` call `vfs::write_file_owned` (absolute, NUL-free, `..`-free paths `<= 255` B/component; root `0o755` parents without symlinks; skip existing if `!overwrite`, overwrite regular files keeping mode/owner, new files take `(uid, gid)` and cache host stat) then unconditionally `store.commit()` (no WAL sync), returning `r.and(commit)`. `read_file`/`read_file_in` delegate to `vfs::read_file` (no symlinks; `ENOENT` / `EINVAL`).
- `browse_changing` drops its `Store` (committing) before `machine::store_changed(store, &changes)`, replaying all recorded `Change`s — even after a mid-batch error — to running kernels on that canonical path under BKL for inotify (`host_change`) and fd/mapping rehoming.

## Dependencies (inbound / outbound)

### Inbound

- `android/native` (JNI bridge for `android/setup`, `android/documents`, `android/file-import`); `harness/cli` (`--import`/`--export` and integration tests).
- `kernel/process` (`machine::{store_changed, take_changed_dirs}` uses `browse::{Change, dir_path}`), `kernel/inotify` (`host_change` consumes `browse::Change`, delegating unshares to `kernel/fileio::host_unshared`).

### Outbound

- `kernel/store` (`Store::{create, open_short, transaction, snapshot, commit, dentry_count, xattr_inos, open_object, open_object_readonly, open_provider_object, truncate_host_object, host_opened, host_closed, create_detached_dir, remove_detached_dir, cache_object_stat, retire_document, has_retired_documents, document_generation}`, namespace/metadata/xattr ops).
- `kernel/vfs` (`dev::ensure_dev_nodes`, `write_file_owned`, `read_file`, `open_config_file`), `kernel/xattr` (`vfs::acl`), `kernel/cred` (`FileCaps`, `XATTR_NAME_CAPS`), `kernel/bug` (`host_call`), `kernel/signal` (`debug::log`, `Errno`), `kernel/process` (`machine::store_changed`), `appine_hal::syncfs`, `tar`, `flate2`.

## Invariants and gotchas

- Export progress total: `total_entries = dentry_count() + 1` includes pruned subtrees, so final `on_progress` snaps to `(total, total, final_bytes)` when fewer entries were traversed.
- Non-atomic `write_file_owned` commit: `write_file_committed` commits even when `vfs::write_file_owned` errors, keeping newly created parent dirs on leaf failure.
- Provider writer leak: an unreported close after `open_write` leaves `HOST_WRITERS` populated in `kernel/store`, blocking object sharing and store `ObjectStat`/`relatime_fresh` caching until process exit; `written` clears `HOST_WRITERS` before re-checking `writable_file`.
- Post-commit replay: `browse_changing` drops `Store` (committing) before `store_changed` and replays partial `changes` on mid-batch error so kernels see committed mutations and `Unshared`.
- Path encoding sync: `encode_path`/`decode_path` must match `android/documents`'s `Documents.documentId`/`percentDecode` (two ASCII hex digits after `%`, no tabs/newlines).

## Open questions

None.
