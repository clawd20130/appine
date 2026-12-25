# android/reports Map

> Static understanding snapshot, not a decision history.
> See `.agents/decisions/android/reports.md` for the paired decision history (decisions from before the split are D6, D24, D29, and the notification, report and diagnostic parts of D10, D14, D15, D18, D19, D21, D23, D28 and D32 in `.agents/decisions/android/service.md`).
>
> Verified: 2026-12-17 (full refresh: 9 claims independently verified — 9 confirmed, 0 partial, 0 refuted)
>
> Maintained: 2026-12-26 (targeted verification only since the full mapping; latest change: `Diagnostics.formatRuntimeLine` normalizes effective Tier 2/3 support via `Settings.normalizeTier`)

## Responsibilities

`android/reports` owns Appine's non-ongoing notifications, fault reports, and process-local diagnostic retention and export:

- creating and locale-refreshing notification channels (`sessions`, `network`, `problems`, `terminal`), and building, posting, redacting, and cancelling non-ongoing notifications (BKL stalls, last-run crashes/ANRs, OpenRC boot failures, listening ports, kill/bug reports, and per-tab bells, program notifications, statuses, and long finished commands);
- building English bug/crash/stall reports and handling report and listen-address copy actions through the non-exported `Notifications.ReportReceiver` (with `Privacy.locked` checks and routing to `NotificationActivity` when privacy mode is enabled);
- capturing bounded process-local logcat and fault reports (`Diagnostics`, `DiagnosticFiles`) independent of `TerminalService` and the kernel lock, and exporting sanitized ZIP archives for Share (`DiagnosticProvider`) and Save.

Root: `android/app/src/main/java/io/github/mthli/appine/Notifications.kt`, `Diagnostics.kt`.

Outside the module: `TerminalService`, the ongoing notification (id 1), foreground-tab detection, and event routing (`android/service`); authenticated private notification copying and `Privacy.locked` (`android/privacy`); export UI and SAF save picker (`android/settings`); process-start installation (`android/native`); manifest declarations and `xml/diagnostic_paths.xml` (`android/build`); kernel kill reports and BKL stalls (`kernel/bug`, `kernel/oom`, `kernel/signal`).

## Key types

- `Notifications` — helper class owned by `TerminalService` managing notification channels (`channelLocales`), BKL stall deduplication (`stallNotified`), monotonic kill notification offset (`killNotifications`, seeded from the clock), per-tab bell timestamps (`bellNotified`), and active per-tab status records (`statusNotified`).
- `Notifications.ReportReceiver` — non-exported `BroadcastReceiver` handling `ACTION_COPY_REPORT` and `COPY_ADDRESS` without starting `TerminalService` or the kernel.
- `Diagnostics` — process-local `internal object` installed in `MainApplication` (`:venus` excluded), retaining rolling logcat and report streams and building ZIP archives and `ACTION_SEND` intents without calling native kernel APIs.
- `DiagnosticFiles` — synchronized two-part rolling store under `noBackupFilesDir/diagnostics` (up to two 256 KiB parts per stream for the current run and one previous run, 2 MiB total).
- `DiagnosticProvider` — non-exported `FileProvider` subclass constrained by `xml/diagnostic_paths.xml` to expose only generated Share archives under `cache/diagnostic-exports/`.

## Public entry points

- `Notifications`: `createChannels`, `crash`, `stall`, `bootFailures`, `listen`, `kill`, `copyReport`, `bell`, `program`, `status`, `commandFinished`, `cancelTab`; companion helpers `listenKey`, `listenEndpoint`, `copyReportAction`, `copyAddressAction`, `copyNotificationText`, and `serviceAction`.
- `Diagnostics`: `install` (from `MainApplication`), `record` (from `Notifications` and `TerminalService`), `environment` (delegating runtime-line formatting to internal `formatRuntimeLine`), `export(context, forSave)`, and `shareIntent`.
- Manifest components: `Notifications$ReportReceiver` and `DiagnosticProvider` (`${applicationId}.diagnostics`).

## Data flow / lifecycle

### Diagnostic retention and export

- `Diagnostics.install(app)` deletes orphaned files in `cache/diagnostic-saves`, initializes `DiagnosticFiles(noBackupFilesDir/diagnostics, 256 KiB)` via `startRun()` (rotating `current-*` parts to `previous-*`), records process PID and `environment(app)`, wraps `Thread.getDefaultUncaughtExceptionHandler()` to record up to 64 KiB of stack trace before chaining Android's handler, and starts daemon thread `appine-diagnostics` streaming `logcat --pid=<myPid> -b main -b crash -v threadtime -T 1 appine:I Rootfs:I TerminalService:I *:W`.
- `Diagnostics.environment(context)` formats app version/code/buildType, Android release/API/manufacturer/model/ABI/page size, and delegates runtime-line formatting to `Diagnostics.formatRuntimeLine(distro, tier, gpu, gpuDmabuf, gui, tier2Supported, tier3Supported)` (normalizing `tier` via `Settings.normalizeTier` against `Settings.isTier2Supported()` / `Settings.isTier3Supported()`) for installed distro label (or `unknown distribution`), effective Tier, optional `, Vulkan GPU (dma-buf)` when `gpu && gpuDmabuf` or `, Vulkan GPU` when `gpu && !gpuDmabuf` (ignoring `gpuDmabuf` when `gpu` is false), and optional `, Wayland GUI`.
- `Diagnostics.export(context, forSave = false)` (`@Synchronized`) runs off the main thread and off `TerminalService`'s worker:
  - When `forSave` is false, uses `cache/diagnostic-exports`, keeping at most the 2 newest prior ZIPs before creating the new archive (3 total max, throwing if old exports cannot be deleted). When `forSave` is true, uses `cache/diagnostic-saves` outside share pruning and `DiagnosticProvider`.
  - Writes `summary.txt`, snapshots from `DiagnosticFiles` (`previous-logcat.txt`, `previous-reports.txt`, `current-logcat.txt`, `current-reports.txt`), `process-exits.txt` (up to 5 `ApplicationExitInfo` records), and for the most recent `REASON_ANR` or `REASON_CRASH_NATIVE`, `trace-status.txt` plus up to 1 MiB of `native-tombstone.pb` (API 31+ native crash) or `anr-trace.txt` (omission/unavailability noted in `trace-status.txt`). No terminal transcripts, command history, environment dumps, or guest files are read.
- `Diagnostics.shareIntent(context, archive)` builds an `ACTION_SEND` (`application/zip`) intent with `EXTRA_STREAM`, `clipData`, and `FLAG_GRANT_READ_URI_PERMISSION` backed by `DiagnosticProvider`.

### Fault, listen, and tab notifications

- Channels: `sessions` (`IMPORTANCE_LOW`), `network` (`IMPORTANCE_HIGH`), `problems` (`IMPORTANCE_HIGH`), and `terminal` (`IMPORTANCE_HIGH` with `enableVibration(true)`). `createChannels()` checks `service.resources.configuration.locales` against `channelLocales`, updates channel names in the current app locale, and returns whether the locale list changed so `TerminalService` can repost the ongoing notification. Existing channels keep user-adjusted importance/vibration settings on upgrade.
- Privacy redaction: `builder()` replaces title and body with `settings_privacy` and `privacy_notification` whenever `Settings.privacyMode` is true. Copy actions (`CopyAction.REPORT` and `CopyAction.ADDRESS`) target `NotificationActivity` (`android/privacy`) when privacy mode is active and `Notifications.ReportReceiver` otherwise; `copyNotificationText` (also called by `TerminalService` for legacy `ACTION_COPY_REPORT` intents) rechecks `Privacy.locked(context)` before writing to `ClipboardManager`, shows a confirmation toast below Android 13, and cancels the report notification by `EXTRA_NOTIFICATION` id for `CopyAction.REPORT`.
- Fixed and problem notifications (`problems` channel):
  - `bootFailures(services)` (id 2): records failure in `Diagnostics`, formats services with ICU `ListFormatter` in the app's locale.
  - `crash(exit)` (id 3): reports previous-run `REASON_CRASH`, `REASON_CRASH_NATIVE` (with signal), or `REASON_ANR` (with description), pairing localized notification timestamp with an English UTC report action.
  - `stall(m, line)` (id 4, `setOnlyAlertOnce(true)`): parses 4 tab-separated fields (`id`, `secs`, `report`, `endLog`), deduplicates via `stallNotified = Triple(m, id, ended)`, records the report in `Diagnostics`, and when updating an already-notified stall checks `activeNotifications` so a dismissed stall notification stays dismissed.
  - `kill(comm, text, bug)` (ids `100_000 + (killNotifications++ % 100_000)`): `bug` holds 3 strings (kernel report line, `\u001e`-delimited kernel log entries, `\u001e`-delimited top unimplemented paths) and attaches `copyReportAction`. `bugReport` prepends `Diagnostics.environment` and records into `Diagnostics`.
- Listen notifications (`network` channel): `listen(line)` parses 5 tab-separated fields (`guest`, `host`, `bind`, `interfaceIndex`, `comm`) with ports validated in `1..65535`. `listenEndpoint` resolves `"*"` / `"::"` / `"0.0.0.0"` via `service.lanAddresses(interfaceIndex)` or validates concrete numeric LAN IPs, formatting IPv6 as `[addr]:port`. Keys use `listenKey(port, hostPort)` = `(tag = "listen:$port:$hostPort", id = 1000 + port)` so distinct host-port remappings do not collide. When `endpoint != null`, attaches `copyAddressAction` with `Intent.setIdentifier(tag)`.
- Tab notifications (`terminal` channel, ids `200_000 + session.id % 100_000`):
  - `bell(session)`: throttled to once per 1,000 ms (`BELL_NOTIFY_MS`), clears `statusNotified`, posts quietly (`setOnlyAlertOnce(true)`).
  - `program(session, title, body)`: clears `statusNotified` and alerts.
  - `status(session, inFront)`: handles `STATUS_BLOCKED`, `STATUS_DONE`, `STATUS_ERROR`; if `status == null` cancels only when `statusNotified` tracked one; if `inFront` marks `statusSeen()` without notifying; deduplicates unchanged `status` records and formats `VtSession.describe`.
  - `commandFinished(session, exitCode, millis)`: notifies for commands >= 10,000 ms (`COMMAND_NOTIFY_MS`), clears `statusNotified`, and formats duration with ICU `MeasureFormat` (`SHORT`: h+m, m+s, or s, dropping zero secondary units).
  - `tab(...)` skips sessions absent from `service.sessions`, falls back from title to `session.title` to `"sh"`, sets subtext `Tab N`, and attaches `MainActivity` `PendingIntent` with `EXTRA_TAB = session.id`. `cancelTab(session)` clears `bellNotified`/`statusNotified` and cancels the notification.

## Dependencies (inbound / outbound)

### Inbound

- `TerminalService` (`android/service`: creates `Notifications`, forwards events, polls, and config changes, calls `Diagnostics.record`).
- `MainApplication` (`android/native`: calls `Diagnostics.install`).
- `SettingsFragment` (`android/settings`: calls `Diagnostics.export` and `Diagnostics.shareIntent`).
- `NotificationActivity` (`android/privacy`: calls `Notifications.copyNotificationText` after unlock).
- `android/tests` (`DiagnosticsTest`, `PrivacyTest`, `RunPolicyTest`, `GpuTest`, `DisplayTest`).
- `android/app/src/test/.../{GpuDmabufSettingsTest,TierSettingsTest}.kt` (JVM unit tests exercising `Diagnostics.formatRuntimeLine`).

### Outbound

- `android/service` (`TerminalService`, `Settings`, LAN address helpers `firstUsableLanIp` / `isUsableLanAddress`).
- `android/setup` (`Rootfs.installed`).
- `android/vt` (`VtSession`, `VtSession.describe`).
- `android/terminal` (`MainActivity`, `EXTRA_TAB`, `ic_notification`, localized strings).
- `android/privacy` (`Privacy.locked`, `NotificationActivity`).
- Android `NotificationManager`, `ActivityManager`, `ClipboardManager`, `FileProvider`, `ApplicationExitInfo`, ICU `ListFormatter` / `MeasureFormat`, and `BuildConfig`.

## Invariants and gotchas

- Notification IDs are partitioned between `TerminalService` (ongoing id 1) and `Notifications` (fixed 2–4, listens `1000..66535`, kills `100_000..199_999`, tabs `200_000..299_999`); any new notification ID must preserve disjoint ranges.
- Every path that posts a tab notification (`bell`, `program`, `commandFinished`) must clear `statusNotified` for that session so later status clearance does not cancel the newer notification.
- All clipboard copy entry points (`ReportReceiver`, `NotificationActivity`, and `TerminalService` legacy intent) must route through `copyNotificationText` and recheck `Privacy.locked(context)` without starting the kernel.
- `Diagnostics` must never call `Native` kernel APIs or run on `TerminalService`'s worker so exports succeed even when the kernel is stuck or stopped.
- Bug reports and `Diagnostics` summaries stay in English regardless of app locale; channel names update on `onConfigurationChanged`, whereas already-posted notifications keep the locale they were built with.

## Open questions

- Should a long BKL stall notification update its elapsed seconds while the stall remains ongoing?

## To verify

- Background heads-up alerts and vibration for `network`, `terminal`, and `problems` notifications on physical devices (existing vs fresh channels, Do Not Disturb, and OEM background/notification suppression).
- Abrupt native-crash capture, real ANR/native tombstone attachments, and vendor logcat retention behavior in `Diagnostics`.
- Live channel renaming on system/app language changes (`onConfigurationChanged`) on a device.
- Notification report/address copying after real biometric unlock on physical devices.
- Hours-scale finished-command duration formatting and display on physical devices.
