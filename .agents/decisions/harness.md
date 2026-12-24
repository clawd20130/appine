# Run and test harness (harness) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: harness"`
>
> Last distilled: 2026-12-24 (HEAD = d6abf024). D1–D8 were seeded by hand from the design doc §13.3
> and the round records in `docs/rounds/`, so their sources cite rounds; later entries cite commits.

## Constraint index (compressed active decisions)

> Full text of D1, D3–D6, D8, D11, D12, D14–D17, D20, D21: `git show 248d79f637c8f05dadc6ef9fdb0733c568c6a468:.claude/decisions/harness.md`

- **D1** — Each `tests/diff` case must print byte-identical output (stderr merged, exit code appended) in a docker container built from the store's own files and under `appine-run`, itself in a container so both sides share the network setup; behaviour that changes with the host kernel version is not compared, and scripts normalise addresses, pids and random markers themselves (round 09)
- **D3** — `-j` lanes (4 on macOS, 1 on Linux hosts and CI) each run on a copy-on-write clone of the store, slowest cases first, and the clones must be rebuilt with `-r` after packages are added to the main store (round 178)
- **D4** — `scripts/ltp` keeps its store on the VM-local `appine-ltp` volume (`LTP_STORE` overrides it), because eight `appine-run`s committing to one store through virtiofs outwaited SQLite's busy timeout and got `EIO` (round 178)
- **D5** — `appine-run` enables the kernel's `borrow-check` by default, and difftest, LTP and the survey treat `appine: internal error` on stderr as a failed case, a `BUG` or a counted line, so measurements with the default build include the check (`--no-default-features` removes it) (round 89)
- **D6** — Integration tests skip without a rootfs tarball or `musl-gcc` unless `APPINE_REQUIRE_ROOTFS=1` / `APPINE_REQUIRE_MUSL=1`, which CI sets so that a missing one fails (rounds 03, 04)
- **D8** — `tests/crash` checks store durability by dropping writes on a dm-flakey device (or killing the process) against a native control run; it needs root, loop devices and dm-flakey in the VM, so it runs by hand, not in CI (rounds 190, 198)
- **D11** — Where Linux 6.1 differs from the native kernel the differential tests run on (unprivileged TIOCSTI), a `tests/guest` program runs on both tiers through `rootfs_programs` and the differential case keeps only what both kernels share (ef5f836)
- **D12** — difftest counts every requested case without an ok or FAIL line as a failed "no result", fails a group name without a script and starts lanes by the script's absolute path, so a lane printing a malformed report line fails its case (1f93e3d)
- **D14** — Cases check only what Linux guarantees: they count processes with the shell's own glob (`set -- /proc/[0-9]*`) rather than a pipeline that races, accept independent answers (DNS A and AAAA) in either order, wait up to 5 s for asynchronous effects such as a joined thread's `/proc/<tid>` going, and read a pipe written by several commands until EOF (404a804, fe4bb2b, c11c1db, 093cb96)
- **D15** — Test files keep their tests in order with a single-use helper after its test and shared helpers after all tests in run order (tests/bench puts `main` right after the types), and helpers appended above the tests drift from this order (50f9284)
- **D16** — rust-analyzer is a component in rust-toolchain.toml and scripts/dev.Dockerfile installs the same rustup components, so a component added to one list but not the other is downloaded again by every `scripts/dev` call (503022d)
- **D17** — scripts/ltp runs LTP's device tests on tmpfs over loop devices (`LTP_DEV_FS_TYPE=tmpfs`, kernel/vfs D21) and `tests/diff/loop.sh` makes its own nodes and waits for autoclear; each test fallocates a sparse 300 MB file in the store's `/tmp`, and the native side sharing the host's loop devices is flaky (recorded in `docs/milestones.md`) (a26c8b4)
- **D20** — difftest, ltp and survey choose Alpine tarballs with `sort -V` and the rootfs tests with `version_key`, as the APK build does (android/native D12), never by lexical order (b014e84)
- **D21** — `appine-run` rejects an inline value on a flag (`--pty=0`) with exit status 2, while options that take a value still accept one inline (`--tier=0`) (c11c1db)

> Full text of D28: `git show 3ad68857ee83ca9bb227d4d55db8611416ae226b:.agents/decisions/harness.md`

- **D28** — Run appine-run on Linux, using scripts/dev from macOS and retaining APFS for host-side differential lanes (7c5e636)

> Full text of D22 and D35: `git show 44857822d009281d401464f940c755961582312e:.agents/decisions/harness.md`

- **D22** — Android CI runs `cargo ndk --platform 30 clippy` against the app’s minimum API level (android/native D3) (0709982)
- **D35** — The Tier 0 test `console_tells_password_input` uses Alpine’s BusyBox `stty` and `read` on a real console to check that password input is true only in canonical mode with echo off and returns `ENOENT` after close, skipping when the tarball is absent (kernel/tty D23) (2b04a43)

> Full text of D2, D7, D10, D23, D25, D26, D31, D40–D42 and D44–D46: `git show 7d5944a3fc6525b64094b83529fe0a48b340a51e:.agents/decisions/harness.md`

- **D2** — Test cases carry `# docker-run-options:` for native containers (capabilities, AppArmor off, e.g., `AF_UNSPEC` inet bind) and `# appine-options:` for `appine-run`, though colima kernel updates can change which cases need AppArmor off (rounds 105, 208; 0b2c3c8)
- **D7** — `scripts/survey` runs real workloads with `APPINE_LOG=1` for human review (`-n` compares natively), reporting ENOSYS and other kernel `appine: unimplemented` counts separately (round 62; 99b4216)
- **D10** — The Android CI job downloads and sha256-verifies pinned `zig-x86_64-linux-0.17.0`, runs `scripts/fetch-ghostty`, and caches only `target/ghostty` keyed by `fetch-ghostty`'s hash without `~/.cache/zig` (b38d29c, 172be7c)
- **D23** — Script comments name the system Appine while lowercase labels, suffixes, function names, and `appine: internal error` grep strings stay lowercase so difftest's timing parser and saved reports stay compatible (248d79f)
- **D25** — `appine-run` forwards SIGINT, SIGTERM, and SIGHUP through `appine_hal::stop_notifier` and `RunOptions::stop` so the first reaches the guest and a second at least 1 s later terminates all guest processes cleanly (5d23297)
- **D26** — `scripts/ltp` rebuilds `appine-run` (unless `APPINE_RUN` is set) and remakes its store when the LTP/rootfs stamp changes, and `scripts/survey` marks incomplete stores with `<store>.partial` so failed creations are remade (5d23297, dcacfb6)
- **D31** — `starnix-overlay` mounts a tmpfs `TEST_TMPDIR` and runs Starnix's overlay tests via `ONLY` filter in one `run.sh` call (`starnix-fs` skips OverlayFs tests, `gvisor-fs` skips only sysfs overlay, and three overlayfs_test cases fail identically in docker) (4b4af75)
- **D40** — TCP filter fallback combines a both-tier test-hook guest program forcing host refusal with `compat9` checks and unskipped gVisor attach/detach tests (retaining the incomparable capability skip) (52dcc177; 20137e4c; d053be24; 39e55b4b)
- **D41** — Privileged `compat10` compares TCP `MSG_TRUNC`/partial writes, route ioctls, `accept4` reservations/timeouts, and DNS-stub endpoints while `net.c` checks Appine's internal DNS answer cap (watch 200–300 ms and 1.5 s timing margins on slow runners) (211a5867, 29e59fd3, 4e01f78b, 73127176; 20137e4c; d053be24; 39e55b4b)
- **D42** — Standalone Android GPU probes (including `cpu-export-blob` GPU readback) and ARM64 shader/C guest compute fixtures isolate host Vulkan driver limits from guest integration defects (87c7d9db, e94c49df)
- **D44** — Android CI caches `target/virglrenderer` separately via `actions/cache@v6` keyed by `scripts/fetch-virglrenderer` immediately after `rust-cache` so `rust-cache` does not interfere and hits persist until the script changes (87f1094f)
- **D45** — Linux CI configures the runner's unprivileged ping group range before `cargo test` so raw ICMP guest tests can open host ping sockets (e8eb1c70)
- **D46** — The Linux 6.12 upgrade plan records hosted CI evidence at `3bc8bfa3` (all 13 `full.yml` jobs, 130 differential cases, and core shard logs; APK from `435d4d9a`), leaving Android device instrumentation tracked separately (cc8723d9)

## Active (full detail)

### D9: Shared host tooling is separate from CLI and differential suites
- **What**: harness owns development containers, CI, benchmarks, LTP, surveys, and crash tools (full-refreshed on `2026-12-12` with 11 verified claims correcting CI cache scope, 25 survey scripts, GPU probe behavior, and `scripts/bench-proot` invariants), while `harness/cli` owns `appine-run`/cargo integration and `harness/diff` owns differential/upstream runners.
- **Why**: Separating independently maintained subsystems makes the oversized parent map practical to read, and 39.0% line drift across 26 commits required replacing its `2026-11-10` baseline with a full source-verified refresh.
- **Tradeoffs**: Cross-boundary work follows child maps while historical decisions keep their original parent tags and stable IDs, and the refreshed map grew to 18,231 B (39.6%).
- **Watch out**: The inherited PTY and competing-waiter limitations were addressed in `harness/cli` and `harness/diff` respectively, while three mobile-GPU device survey bugs remain recorded in `harness.md`.
- **Source**: 16ac7a2 (list since updated by 1f93e3d, 1459292 and ce8a9ce; bug list by 5d23297, 7c5e636, dcacfb6, 6d9a9e8, f5c09f7, d9e1f0c, 300d384 and ca8c583); 8a17e4a9; d053be24; 60790c14; 39e55b4b, 095afd47, 5980ca1d

### D13: Kernel fixes and features get a differential case that reproduces their calls
- **What**: Each fix adds a case that reproduces the calls in Python, C or busybox to a differential group (an existing one such as edge-cases, namespaces, pty, fork, nsports, compat2 or mount, since the third map-bug triage one privileged group per batch, compat5 to compat10, and for a new feature a case of its own such as vdso or overlay-inotify) instead of a kernel unit test or the real program (nginx, tmux), checks that it fails with the previous binary (moving a check whose trigger a later fix removes to one that still fails without the earlier fix, as `stale.c` in edge-cases moved to a seccomp filter installed with TSYNC), has C cases define the kernel constants and structures they need, since the image has no Linux headers, runs anything that could hang under `timeout`, and removes the Starnix and gVisor skips the fix makes pass.
- **Why**: Native Linux is the reference for each fix's semantics, the programs that hit the bugs are not in the difftest store, gtests skipped for a fixed bug guard nothing until their skips are removed, and a C case that fails to compile on both sides prints the same and passes.
- **Tradeoffs**: The programs themselves are not exercised, each interrupted wait costs 100 ms, timing cases such as `stale.c` take seconds on each side, `O_SYNC` durability is not checked, compat5 to compat10 need `--privileged` on the native side, values that differ between the sides are compared by range or relation (oom_score) or filtered to the case's own (`/proc/locks`), and checks whose answer depends on the host (block counts on the macOS development host's APFS, tmpfs `O_DIRECT` where 6.8 differs from the 6.1 contract, writing the VM's global fs.mount-max) are left out.
- **Watch out**: CI's newer native kernel may differ (netlink group counts, block accounting, the fs.mount-max default, the order of overlay events, sealed system mappings for vdso's mprotect checks), unprivileged user namespaces depend on the native host's settings (Ubuntu's `apparmor_restrict_unprivileged_userns`), the nftables rate case needs ten sends to finish well within half a second, and `stale.c` loses its reproductions without failing when the waiting thread takes more than 0.3 s to start its wait; cgroup quota/period comparisons require a native CPU controller, and thread procfs checks compare readability rather than unstable contents.
- **Source**: 96cd8bd, 65c44f6, d8136b6, e020977, ea08993, 68cafce, 0a4712e, f6a82cc, b43ff37, dcacfb6, 5d7b936, 39ea702, 99b4216, 16364c0, d7076fc, edd7f95, 970cf6a, f5c09f7, 9593bae, 27609fe; 45be9fae; 20137e4c; d053be24; 39e55b4b

### D18: Starnix's PTY scenarios run from files packed into the difftest script
- **What**: A `# difftest-files:` line makes scripts/difftest pack that `tests/diff/<dir>` as a gzipped, base64 ustar archive prepended to the script, which both sides unpack with busybox into `/tmp/difftest-files/<dir>`, and the line-discipline case runs all 83 of Starnix's recorded scenarios (copied unchanged with Fuchsia's licence) one by one against the native kernel.
- **Why**: The scenarios and generator are about 410 KB, a difftest script travels as one `sh -c` argument (128 KB limit), neither side has the work tree, and the store should not change for test data.
- **Tradeoffs**: Packed files count towards the 128 KB, behaviour that changed after 6.1 is compared with the native kernel, and a future failing scenario needs the removed skip mechanism back.
- **Watch out**: CI's native kernel may trace some scenario differently, the generator's 2 s deadlines leave little margin at Tier 0 (where the case takes about three minutes), and updating the copied files must keep the README's commit current.
- **Source**: 24ecd25, 8dc166b

### D19: Fuchsia Starnix's and gVisor's syscall tests run as differential cases, built in CI
- **What**: scripts/build-starnix-tests (a pinned Fuchsia commit and googletest built with clang statically against musl) and scripts/build-gvisor-tests (gVisor's BUILD files parsed with awk, building only the programs the cases name plus helpers) make tarballs that difftest installs into its store and image when their VERSION changes and CI caches by the build inputs' hash, and six `starnix-*` cases by subsystem (plus starnix-overlay, D31) and four `gvisor-*` cases ship the shared `tests/diff/gtest/run.sh` through difftest-files, which runs each test in its own process under `timeout -s KILL 60` with stdin from `/dev/null`, skipping divergences by name under a comment naming the map item, the decision or the native-side cause.
- **Why**: Both suites are Linux-validated gtest corpora (gVisor's covers AF_UNIX, netlink, ptrace, mounts, PTYs and signals in depth, Appine's weaker areas), and while only mmap_test and the waitpid programs had cases and CI never built the tests, the cases passed vacuously there and the other built programs guarded nothing.
- **Tradeoffs**: Skip lists must be edited when a recorded deviation is fixed or the fix goes untested; programs that reboot, suspend, set the VM's clock, test features Appine decided against or need devices are left out, tests that hang on both sides or sleep 10 s or more by design are skipped, and tests the native side is denied under this VM's AppArmor (a file-capability test in an unprivileged user namespace) are not compared; the awk build breaks if gVisor changes its BUILD format; building needs the network, and the suites add about 15 minutes to a one-lane run.
- **Watch out**: CI's newer native kernel may differ on tests that pass under 6.8, googlesource must keep serving fetches by hash on cache misses, privileged cases act on the development VM, busybox's `timeout` sends only SIGTERM unless told otherwise, Pty.SendSignals hangs only under difftest for a reason not found, and a Fuchsia or gVisor upgrade can change tests and need new skips.
- **Source**: 1459292, e03c0cc, 612d238, c11c1db, 70c1bc6, ce8a9ce, 84ff4a7

### D24: CI is split into quick checks, the Android build and nightly full tests
- **What**: ci.yml runs fmt, clippy and cargo test on pushes/PRs outside docs, `.agents`, Markdown or `android/`; android.yml runs on Android/core/script changes or manually; full.yml runs nightly at 02:00 China time (when develop had a commit in 25 hours), on pushes to master and manually, split into `build` (builds release `appine-run` as a 7-day `overwrite: true` artifact and populates Starnix/gVisor caches), parallel `checks` (network `--test rootfs`, extended lockstep, clang engine/lockstep, plus Wayland suites in D49) and ten `fail-fast: false` single-lane `difftest` matrix shards running `scripts/difftest -R` (D38, with `gvisor-fs-devices` covering filesystem and device groups); quick workflows cancel superseded runs and the performance probe is dropped.
- **Why**: Frequent pushes waited 16–30+ minutes for rarely changing suites, running all differential groups serially took ~35 minutes and forced full re-runs on one intermittent failure, and dropping the `_programs` suffix on CLI integration targets required updating `full.yml` to `--test rootfs`.
- **Tradeoffs**: Differential regressions surface nightly unless run locally/manually, sharding uses more total runner minutes (each shard initializes its own Alpine store in ~20 s) and passes `appine-run` via a 7-day artifact, nightly runs use master's copy of `full.yml` until merged, and Tier 1's Neoverse N2 overhead is no longer logged in CI.
- **Watch out**: Scheduled runs read `master`'s `full.yml` until merged (`workflow_dispatch --ref <branch>` uses the branch copy), keeping `full.yml` synchronized with `hosts/cli/tests/` target names is required to avoid breaking `checks`, `Re-run failed jobs` fails after the 7-day `appine-run` artifact expires, unbalanced `core-1`/`core-2` slices can skew shard time, CI's newer kernel differs from colima 6.8 (D36), and Android build inputs outside path filters go unbuilt.
- **Source**: 0202f1e, 48dce39; ba6200f (D36); 4083007 (`-R` and manual runs' branch); 36083476; 20137e4c; d053be24; 39e55b4b; 2e6c1894, 231480cb, 47231a42, c12367ff

### D27: Both sides start every case from the same files
- **What**: difftest exports the store's bin, etc, home, lib, media, mnt, opt, run, sbin, srv, tmp, usr and var (with `/tmp` and `/var/tmp` empty) into the native image, labelled `appine.export` with that list and exported again when it changes, and both sides remove `/root` and `/tmp` before each case and make them again (modes 700 and 1777); the shared gtest runner still deletes gVisor's `/tmp/exec-only-*` leftovers and restores `/tmp` to 1777 within its case.
- **Why**: The native image held only six top-level directories while the reused Appine lane store kept `/root` (Go's and uv's caches) and `/tmp` between groups and runs, so cases made `/var/run` and cleaned up by hand, and leftovers (gVisor's fs tests leaving `/tmp` 0777, pid-named files from a failed ExecTest.ExecuteOnlySpecialFiles) made later cases fail like regressions.
- **Tradeoffs**: Go and uv rebuild their caches every run, the first run after a change to the list exports the image again, and the intermittent ExecuteOnlySpecialFiles failure is only recorded as a known flaky test.
- **Watch out**: A case that relied on files an earlier case or run left in `/root` or `/tmp` now finds them gone.
- **Source**: 5d23297, f6a82cc, 84ff4a7, 6d9a9e8, f5c09f7

### D29: One difftest runs at a time, and a case whose suite is not built reports SKIP
- **What**: The host output-directory lock now covers all lanes (harness/diff), and the legacy check makes `target/difftest/.lock` a symbolic link naming its pid before it touches the store and a second run waits, checking the holder with `ps -p` and taking a dead lock (or an earlier version's lock directory) over by moving it aside and putting back a newer lock it moved by mistake (lanes run under their parent's lock); a case calling `run.sh <suite> "$SKIP" <programs>` is reported SKIP, counted but not failed, when `target/<suite>-tests` has no tarball, and fails when the tarball lacks a named program that SKIPPED.txt does not list as not building.
- **Why**: Runs share `target/difftest` (per-case outputs, lane claims, lane clones that `-r` deletes), so a second run started during one made both report nonsense, and a case without its suite printed the same "not installed" line on both sides and passed, so verifying a fix by removing its skips proved nothing locally; the first lock, a directory made before its pid file, could not tell a killed run from one starting, let two waiters take a dead lock together and took another user's live run (`kill -0` failing with `EPERM`) for dead.
- **Tradeoffs**: Runs are serialized, so another tier or an agent waits instead of sharing the VM; SKIP keeps exit status 0, so a missing suite is visible only in the output.
- **Watch out**: A pid reused by an unrelated process after a run was killed keeps the lock held until that process ends (`rm target/difftest/.lock` frees it), the host needs `ps -p`, and a case written in another shape than `run.sh <suite> "$SKIP"` escapes the absent-program check.
- **Source**: 3c6bf5e, 300d384

### D30: Container engines are surveyed on their native drivers with storage of their own
- **What**: Surveys of their own (podman-rootless, podman-overlay, docker-overlay, podman-rootless-overlay, docker-rootless-overlay) give each engine its own storage root, run root, data root and socket, the overlay ones on a tmpfs natively because docker's overlay root cannot be an upper layer, and check probes, changes over image layers, diff, commit, build, volumes (`:O` included), whiteouts, `user.overlay.opaque` and start time; rootless docker runs dockerd inside RootlessKit's host network with containers on `--network none`. The network survey exercises both bridge settings, routed rejection, published ports and consecutive bridge and endpoint DNAT.
- **Why**: Whether the engines really use Appine's overlay, including rootless podman's own `userxattr` mounts and rootless containerd's layer extraction, needs a run of each with its native driver compared with native Linux, without disturbing the vfs surveys' images.
- **Tradeoffs**: Image pulls require network access, rootless Docker’s usual TUN-based startup and networking stay untested, and the Linux 6.12 batch timings exclude the separate 32 s fresh-image rerun that restored Podman’s file capability.
- **Watch out**: The overlay survey’s recursive chown can clear capabilities in cached rootless Podman layers, rootless Docker builds report “driver not connecting” on both sides, and engine updates can change probe output or break manual startup.
- **Source**: 5d7b936, 450fb00, 869de68, 8089088, f7ddba97, bf58b501

### D32: What native Linux cannot show is checked by guest programs in cargo tests
- **What**: Appine's own reports and internals are checked by `tests/guest` programs that `rootfs_programs` and `guest_programs` run rather than by differential cases: exception reports against the lines Linux writes with Appine's synthesized ESRs (`crashlog.c`, kernel/signal D23), unimplemented paths logged once (`bugs.c` and a test reading `appine-run`'s stderr, kernel/signal D24), a 2.5 s BKL hold through test hook 12 (`stall.c`, kernel/process D38), a host spawn whose thread start fails through test hook 13 followed by a spawn on the same console (`bugs.c`, kernel/process D53), readv on `appine-run`'s host stdio answered as input arrives, within 20 s per answer (`stdinreadv.c`, kernel/vfs D22), clones sharing data until written (`reflink.c`, kernel/store D17) and a shootdown race forced every round (`cowspin.c` under a 60 s limit, kernel/mm D39), the last four at both tiers.
- **Why**: The native side cannot set a global sysctl from a container, differs in ESRs, CPU numbers and pids, answers `FICLONE` with `EOPNOTSUPP` on ext4 and has no BKL watchdog or host stdio, a hang seen only under full-LTP load needs a reproduction that fails every time, and thread creation cannot otherwise be made to fail, nor spawn be called on a console outside a Machine test.
- **Tradeoffs**: These programs encode Appine's own formats and are not compared with native, the watchdog and spawn-failure tests run only in debug builds (the watchdog ones adding about 3 s each), `stdinreadv.c` checks only the read side (a writev's atomicity against other writers is not observable deterministically), `reflink.c` checks contents and errors rather than the sharing itself, and python.sh now prints the same line for a correct clone and for `EOPNOTSUPP`.
- **Watch out**: A slow runner skips crashlog's ratelimit item with only an `ok ratelimited (skipped: too slow)` line and could approach cowspin's 60 s limit or fail `stdinreadv.c` by taking 20 s for one answer, crashlog's items depend on engine alignment checks that could change, and a thread start between arming hook 13 and the host's spawn would take the failure instead.
- **Source**: 7b7f73b, 99b4216, 64a6107, df6ee70, f51f688, a36860b, 143bb86

### D33: Skipped suite tests are re-run on both sides and unskipped when they match
- **What**: Every skipped Starnix and gVisor test except the slow, hanging and incomparable ones was run on both sides, those matching natively were unskipped (narrowing wildcards where only some instances still differ), and a test that passes alone but fails within its whole case stays skipped.
- **Why**: Skips added with the suite cases (70c1bc6, ce8a9ce) outlived the fixes for their causes, so about 140 passing tests guarded nothing and several skip comments named causes that no longer existed.
- **Tradeoffs**: The suite cases run about 140 more tests, and tests that skip themselves on both sides now run only to report that.
- **Watch out**: The unskipped tests were compared only against colima's Linux 6.8, so CI's newer native kernel may answer some of them differently.
- **Source**: f713148

### D34: FUSE is compared with native through real daemons and one written in the case
- **What**: difftest installs fuse3, fuse-overlayfs, sshfs, openssh-sftp-server and rclone into its store; `fuse` drives fuse-overlayfs (I/O, namespace and attribute changes, xattrs, programs run from the mount, mappings read on demand, errors and unmount) and a Python daemon of its own that counts lookups not forgotten after `drop_caches`, which a `settle` helper polls every 0.1 s for up to 5 s until they equal the counts Linux leaves, and `fuse-tools` mounts sshfs against a local sftp-server as root and through fusermount3, and rclone (kernel/fuse D1).
- **Why**: FUSE behaviour has to match a real kernel with the daemons people use, and forgets need counts no packaged daemon reports.
- **Tradeoffs**: The store gains five packages, the native side needs `--device /dev/fuse`, the case writes `drop_caches` on the whole docker VM, interrupts, oversized requests, notifications and a refused INIT are covered only by unit tests or not at all, and the counts Linux leaves are written into the case, so a change in which nodes Linux keeps needs the case edited.
- **Watch out**: Alpine's sshfs and rclone versions change what the cases see, and a forget taking more than 5 s on a loaded runner would still fail the group.
- **Source**: c008749, 3957a03, 8f50f11

### D36: Cases compare only what CI's native kernel and the development VM both answer
- **What**: Where CI's native side (kernel 7.x, SVE and AArch32 at EL0, 1 MiB `rmem_default` and `rmem_max`, `fs.suid_dumpable` 2, docker's stack limit, overlayfs defaulting to `redirect_dir=on`) answers otherwise than colima's 6.8, cases compare relations (buffer bounds, the dumpable flag against `fs.suid_dumpable`) or name 6.1's options (`redirect_dir=follow`), checks newer kernels answer otherwise move to `tests/guest/linux61.c`, which `rootfs_programs` runs on both tiers (D11), and about 170 suite test instances are skipped under their cause.
- **Why**: full.yml's differential tests failed every run from 2026-11-09, mostly because CI's native side answered differently, not Appine.
- **Tradeoffs**: The skipped suite tests compare nothing now (eight of the syslog ones comparable on both sides), and 6.1's answers are checked only in Appine and natively on 6.8, not on CI's kernel.
- **Watch out**: The runner image can change its kernel or settings again, the namespaces timeout may be a real pid-namespace teardown race, and the one-off CI failures of namespaces and netmap are recorded as known flaky tests in `docs/milestones.md`.
- **Source**: ba6200f

### D37: CI saves the suite caches by themselves and uploads the differential tests' diagnostics
- **What**: full.yml restores and saves each suite cache right around its build in `build`, restores only the needed suite cache per `difftest` shard, samples `vmstat` every 10 s during differential tests (stopped by a trap), and uploads `*.appine.err`, `failed/` outputs and `vmstat.log` as `difftest-<shard>-attempt-<run_attempt>` regardless of outcome before removing the store (having removed the temporary `sy-sample.log` and `strace`/`gdb` probes after the CI livelock fix in 23e3b01e).
- **Why**: Whole-job caching lost Starnix/gVisor builds on failing runs, CI stalls needed low-overhead host diagnostics, and keeping the temporary `strace`/`gdb` install and 30 s sampler added ~15 s per shard after the livelock was fixed.
- **Tradeoffs**: Every shard uploads an artifact, multi-lane `-j` stays off on CI to avoid VM timing flakes, and future non-watchdog host stalls would require re-adding thread-level `strace`/`gdb` probes on demand.
- **Watch out**: Without the temporary probes, a non-BKL host stall leaves only `vmstat.log`'s host `sy`/`cs` anomalies and no per-thread stack dump.
- **Source**: 4b5f458, 2e6c1894, 45495baf, 6e80c7a0, f5220571

### D38: `difftest -R` reruns failed groups once and passes those that pass as flaky
- **What**: `-R` collects the failed groups (from the single-lane loop, the lanes' report lines and lanes that never reported) and reruns each once, alone on the main store after all the others; one that passes prints `flaky <name>`, counted in the summary and not failed, one that fails again prints its second report too, the first failure's outputs stay in `target/difftest/failed/` for full.yml's upload (D37), and full.yml runs `scripts/difftest -R`.
- **Why**: On CI's one lane a single group failing only sometimes failed the whole 30-minute run, and telling it from a regression meant starting another run by hand.
- **Tradeoffs**: A regression that fails only some of the time passes CI as flaky, with the `flaky` lines and the uploaded first outputs as its only trace, and each failure costs one more run of its group.
- **Watch out**: Flaky reports need reading or intermittent Appine bugs go unnoticed (the FUSE forget failure, kernel/fuse D2, was one), and a group whose first failure leaves state in the shared store can fail its retry for that alone.
- **Source**: 4083007

### D39: The gtest runner dumps a hung test's threads with their syscalls
- **What**: `tests/diff/gtest/run.sh` (D19) writes each test's name to `/tmp/gtest.cur` with the builtin echo and runs it in the foreground; a background watcher checking every 5 s writes a test seen for 45 s to `hang.out`, one `hang:` line per thread of its process tree (the processes whose command line has `--gtest_filter=<test> ` and their descendants) with pid, tid, name, state and its `syscall` file (kernel/procfs D40), and the main loop prints those lines after the test's line only when it exited 137 and `hang.out` names it.
- **Why**: CI's hangs left only `exit 137`, and a dump taken while the test still hangs shows which syscall each of its threads waits in.
- **Tradeoffs**: One sleep and one date every 5 s for the whole run, a test can see one more process in the system, and on the native side Yama makes most `syscall` files unreadable (the watcher is no ancestor), so only Appine's dumps are useful.
- **Watch out**: A test that kills its process group or every process stops the watcher for the rest of the run, and a dump finishing just after its test ended leaves a stale `hang.out` that only the name check keeps from the next test.
- **Source**: f1212d8

### D43: Mobile GPU compute and llama.cpp surveys verify output correctness before throughput

- **What**: Compute and `llama.cpp` surveys in `docs/mobile-gpu.md` run matched multi-run and reversed-order passes (five fresh Tier 1 stores for compute medians/ranges; Q4_0 models at 4 threads, 128 prompt and 32 generated tokens across three repeats with per-invocation restarts on Vulkan failure), show text correctness checks before throughput, and run matched native Android CPU/Vulkan controls to isolate Appine and Venus from vendor drivers.
- **Why**: Completed Vulkan benchmarks can report high throughput while producing wrong text, and guest logs alone cannot separate Appine/Venus bugs from vendor shader or driver defects.
- **Tradeoffs**: Fixed configurations cover specific workload shapes, default-first ordering warms guests for `appine-gpu`, workaround throughput needs separate measurement, and published S25 Ultra Vulkan rates reflect configurations that failed text checks.
- **Watch out**: Warm-up, run order and thermal throttling affect timing comparisons, and the underlying PowerVR and Adreno shader/driver defects remain open.
- **Source**: f968cd03, d6affc8b, 69be5b52, e08e3271, 975ab76b, 9d6e04fe, 1a4b3cd1, 1157df2d

### D47: Appine and PRoot benchmarks start from identical rootfs files

- **What**: On ARM64 VM-local ext4, `scripts/bench-proot` runs chroot and static PRoot 5.4.0 with and without `-l` on a shared rootfs, compares Tier 1 on a store imported from the same tarball, and alternates filesystem timing rounds.
- **Why**: Matching files, storage and timing helpers isolates runtime costs while allowing PRoot to use its seccomp and process-memory acceleration.
- **Tradeoffs**: Sharing the rootfs saves VM space but requires workloads to confine writes to `/tmp` and clean up after each run, and the Apple Silicon VM timings apply only to that host configuration.
- **Watch out**: Keep the four initialized bytes in the freestanding binaries’ data segment to avoid a PRoot 5.4.0 loader `SIGBUS`, and retain package versions alongside timing results.
- **Source**: 70718418, 095afd47

### D48: `README.md` publishes an 8-workload dual-reference performance table backed by `docs/proot-benchmark.md`

- **What**: Rerun the full `scripts/bench-proot` suite and `appine-bench` on `cde1581f` to refresh `docs/proot-benchmark.md`, and publish an 8-workload Native (1.0x) vs Appine Tier 1 vs PRoot (`seccomp`, `-l`) summary table in `README.md` with warm-session and mobile-device caveats.
- **Why**: Presenting Appine's architecture trade-offs in `README.md` required current post-optimization dual-reference measurements rather than stale `2026-11-30` numbers.
- **Tradeoffs**: Published numbers come from an Apple Silicon ARM64 Linux VM rather than a physical Android phone and will drift unless refreshed after major performance changes.
- **Watch out**: Future DBT, kernel, or PRoot benchmark changes can make `README.md` lag behind `docs/proot-benchmark.md` or `HEAD` if not updated together.
- **Source**: 04369f55

### D49: Curated Canonical WLCS conformance and Wayland E2E/fuzz suites run in nightly CI

- **What**: Pin Canonical WLCS v1.8.1 (`2b385328366d`) built in Docker via `scripts/build-wlcs`, bridge `wlcs_server_integration` v2 / pointer v1 / touch v1 to `Compositor` via a zero-new-dep `tests/wlcs/integration/` `cdylib`, enforce 52 non-vacuous tests across 15 groups in `tests/wlcs/wlcs.filters` via `scripts/wlcs` (categorizing all 1,173 exclusions), and wire cached `wayland_apps`, 3-seed 60k-step fuzzing, and `wlcs` into `.github/workflows/full.yml`.
- **Why**: Auditing `appine-wayland` against real upstream `libwayland-client` semantics required an external conformance suite and automated nightly execution of all three Wayland test tiers without floating-WM false failures.
- **Tradeoffs**: Maintaining `wlcs.filters` and the standalone `tests/wlcs/integration/Cargo.lock` adds light upgrade maintenance, and nightly `full.yml` adds ~1–2 minutes on cache hits.
- **Watch out**: Changes to `core/wayland` globals or error semantics intentionally fail `scripts/wlcs` when exact per-group pass counts in `wlcs.filters` change, and upgrading `scripts/build-wlcs` requires verifying bundled glibc/libstdc++ symbol compatibility with `ubuntu-24.04-arm`.
- **Source**: ac392ed7

### D50: Android CI runs host-compiled Venus dma-buf decoder diff tests after fetching virglrenderer

- **What**: Run `hosts/android/gpu/tests/run` as a step in `.github/workflows/android.yml` after `scripts/fetch-virglrenderer`, building the Venus decoder with and without `dmabuf.patch` against `hosts/android/gpu/tests/decoder/fake_host.c` and diffing their execution traces.
- **Why**: Verifying that off-by-default dma-buf emulation matches the unpatched decoder requires the Venus protocol headers and virglrenderer sources that only the Android workflow fetches.
- **Tradeoffs**: The C tests run only when `android.yml` path filters match, require a host C compiler, and model a single Adreno host in `fake_host.c`.
- **Watch out**: Runner `cc` upgrades can introduce warnings under `-Werror`, and virglrenderer updates may require extending `fake_host.c`.
- **Source**: 38b529d4

### D51: Venus PRIME dma-buf sharing is verified by `tests/guest/prime.c` and `worker_test`

- **What**: Exercise guest Venus PRIME dma-buf sharing via `tests/guest/prime.c` and `hosts/cli/tests/gpu.rs` (built on arm64 with `musl-gcc` over `Machine::start_with_devices` and a fake renderer) and extend `hosts/android/gpu/tests/run` to build and run `worker_test`.
- **Why**: `Machine::start_with_devices` lets `hosts/cli` host a fake renderer without production changes, enabling end-to-end guest PRIME coverage alongside host-side worker IPC tests.
- **Tradeoffs**: The compiled guest PRIME test runs only on arm64 hosts.
- **Watch out**: None noted at commit time.
- **Source**: f25b5362

### D52: Android CI runs pure-JVM unit tests via Gradle and labels the Venus dma-buf C test step

- **What**: Run `./gradlew testDebugUnitTest assembleDebug lintDebug --console=plain` in `.github/workflows/android.yml`, rename the host C test step to `Venus dma-buf C tests` with an accurate description, and refresh `.agents/maps/harness.md`.
- **Why**: Pure-JVM Android unit tests such as `GpuDmabufSettingsTest` need automated CI execution, and the Venus C test step description had fallen behind its expanded coverage.
- **Tradeoffs**: Slightly extends the Android CI Gradle step in exchange for catching JVM unit-test regressions automatically.
- **Watch out**: None noted (`testDebugUnitTest` completes locally in under a second).
- **Source**: 9c63d02b

## Superseded

- ~~Line-discipline scenarios skipped by group until fixed (24ecd25)~~ → replaced by **D18** in 8dc166b (2026-11-07)
- ~~Each Starnix test captured with `$(timeout 60 …)` (1459292, kept in 612d238)~~ → replaced by **D19** in c11c1db (2026-11-07)
- ~~Starnix cases with their own runner loops, only mmap_test and the waitpid programs, and no CI build (1459292)~~ → replaced by **D19** in 70c1bc6 (2026-11-07)
- ~~A Starnix-only runner at `tests/diff/starnix/run.sh` (70c1bc6)~~ → replaced by **D19** in ce8a9ce (2026-11-07)
- ~~Cases clean up what they leave in the reused lane store's `/tmp` themselves (5d23297, f6a82cc, 84ff4a7)~~ → replaced by **D27** in f5c09f7 (2026-11-09)
- ~~difftest's lock as a directory holding a pid file, checked with `kill -0` (3c6bf5e)~~ → replaced by **D29** in 300d384 (2026-11-10)
- ~~`stale.c` reproduces the stale deadline through an unmapped timeout and prints only the later 3 s wait (9593bae)~~ → replaced by **D13** in 27609fe (2026-11-10, no SUPERSEDES declared)
- ~~CI caches `target/ghostty` and `~/.cache/zig` by fetch-ghostty's hash (D10, b38d29c)~~ → replaced by **D10** in 172be7c (2026-11-11)
- ~~Manual full.yml runs also use master's copy (D24's watch-out, 0202f1e, 48dce39)~~ → replaced by **D24** in 4083007 (2026-11-11)
- ~~The native side's forgets must arrive within the 1 s the case sleeps after `drop_caches` (D34's watch-out, 3957a03)~~ → replaced by **D34** in 8f50f11 (2026-11-11)
- ~~D9 combined ownership of the newly extracted child modules~~ → replaced by **D9** in 60790c14 (2026-11-15; scope only, inherited implementation decisions remain here)
- ~~Single-job serial `full.yml` execution in D24 (0202f1e, 48dce39)~~ → replaced by **D24** in 2e6c1894 (2026-11-22, implicit refinement)
- ~~Temporary 30 s `sy-sample.log` sampler (45495baf) and `strace`/`gdb` deep probes (6e80c7a0) in `full.yml`~~ → removed under **D37** in f5220571 (2026-11-22)
- ~~The five-shard full differential workflow~~ → replaced by **D24** in 231480cb (2026-11-24)
- ~~The nine-shard full differential workflow~~ → replaced by **D24** in 47231a42 (2026-11-24)
