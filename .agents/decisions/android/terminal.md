# Terminal screen (android/terminal) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: android/terminal"`
>
> Last distilled: 2026-12-24 (HEAD = d6abf024). D1–D3 were seeded by hand from the retired design
> doc §11.5 and the round records in `docs/rounds/`, so their sources cite rounds; later entries
> cite commits.

## Constraint index (compressed active decisions)

> Full text of D51–D52: `git show 410ef192ce13aa39fc4661c0cfa032f917066801:.agents/decisions/android/terminal.md`

> Full text of D2, D6, D9, D12, D16–D17, D22 and D23: `git show 248d79f637c8f05dadc6ef9fdb0733c568c6a468:.claude/decisions/android/terminal.md`

> Full text of D19, D21, D24, D26–D29, D33–D35 and D37: `git show c1a37da58eada92fc78df580db7b870071cab435:.claude/decisions/android/terminal.md`

- **D2** — Appine's messages (`VtSession.showMessage`, `appine_vt_message`) are inserted above the cursor line with the cursor saved and restored, skipped on the alternate screen, overwriting the guest's saved-cursor slot (round 195; 6ffb912)
- **D6** — vt.rs's `Tab` holds the kernel handle rather than an `Arc<Machine>` and looks the kernel up per console read, so the service must release tabs before shutting the kernel down or a restart can open the new store before the pump's read returns (ff9e2f9)
- **D9** — A wide cell's glyph is scaled evenly by two cells over the measured advance of "水" (1.2 with JetBrains Mono and Noto Sans CJK), centred and still shrunk when wider, switched by `VtView.setFillWide` from the setting, and a CJK fallback that is not one em wide fills differently (0478dd5)
- **D16** — Terminal Kotlin files read in execution order (types first, callbacks as they fire, each helper after its first caller, companion last) and vt.rs follows VtNative.kt's order, and reorders must keep initialised properties in their textual order, which is the order Kotlin initialises them in (a546fea, 3511da5)
- **D17** — Drawing and preference writes use androidx.core's KTX helpers (`edit { }`, `createBitmap`, `Canvas.withClip`, `withScale`) because lint's UseKtx warnings fail the build (android/native D10) (4c1a3ce)
- **D21** — The tab row and the extra keys scroll under their fixed buttons with an end padding as wide as them and `clipToPadding` off, fading over `ExtraKeysView.FADE_DP` (32 dp) up to a blank strip, so `ExtraKeysView.scrolls` must compare the grid with the room between the paddings and an OEM font or label change can put the fade over a glyph (a75981b, db4f809)
- **D22** — `revealCurrentTab` brings the current tab back into view `RETURN_TO_CURRENT_TAB_MS` (3 s) after the tab row rests, a touch on the row cancelling the wait and a release or finger-less scroll restarting it, while a tab change still scrolls at once (1118f81)
- **D23** — The tab bar less its buttons and, while it can scroll, the extra keys up to the last column are excluded from the left-edge back gesture, within Android's 200 dp per window edge, which the selection handles' rectangles (D34) share (ced9f06, 9f21a29)
- **D24** — `TabBarView.render` keeps one holder per session and matches tabs by position, sliding moved tabs and the indicator (200 ms) and rolling only the changed digits (300 ms), which relies on sessions being added only at the end and on tabular digits (afd086a, 1c6c1bc, 759d0b4)
- **D27** — `TabBarView` owns the tab bar (tabs, numbers, animations, the return to the current tab, the back-gesture exclusion and its constants) behind a `Target` that `MainActivity` implements, and must be built after DynamicColors is applied because it reads its colours when built (d965886)
- **D28** — Strings naming the app say Appine in both locales, while the package, `libappine.so`, log tags, thread names and XTVERSION keep "appine" (3f04bf5)
- **D29** — ⋮ opens a `PopupMenu` with `Gravity.END` in `Widget.Appine.MorePopup` (a toolbar overflow style) offset by -3.5 dp and 4 dp, tuned by eye for left-to-right with ⋮ at the screen's edge (1ee3562)
- **D33** — `appine_vt_message` writes a CAN before a kill report when the parser is not at ground, so the report's room depends on that check and the unfinished sequence is dropped (fcf4c93, 3beb038, b43ff37)
- **D34** — Selection handles flip at the screen's edges, and their bounds plus the touch slop are excluded from gesture navigation from `onDraw`, sharing Android's 200 dp per edge with the bars (D23) (f77b591)
- **D35** — Every `VtNative` body runs in `guarded!` without throwing, so a panic shows as a missing frame or an ignored key, and one inside the pump leaves that tab's output unread until it is reopened (be72f31)
- **D37** — `KEYCODE_MENU` reaches programs as `CSI 29 ~`, ⋮ is labelled "More options", and `VtNative.resize` returns the resize replies (mode 2048) for `VtSession.resize` to write at once (64e5c33)

- **D51** — Internal `TabNumber` owns its roll/blur constants and uses `TabBarView.STANDARD`, while shared `Ui.kt` dp/themeColor/themeDrawable/touchFeedback extensions read current resource density and can be silently shadowed by same-named members (4311150)

- **D52** — `MainActivity` reads `Settings.fillWide` in onStart and onSettingsChanged for VtView.setFillWide, including before service binding (0553229)

> Full text of D45, D47, D49, D53, D54: `git show 221a89b12e1dffa7b1432b9076078c1bffde46cb:.agents/decisions/android/terminal.md`

- **D45** — Clear screen follows Ghostty on the primary screen only, Reset terminal clears both screens, scrollback and modes while keeping Appine options and OSC 10–12 colors, and an at-prompt shell receives form feed; reset retains progress/status records and forgets prompt cursor movement until the next mark (600700b, 5256ae2; d053be24, 39e55b4b)
- **D47** — Cursor blinking defaults on and shape/blink settings reach every session, while DECSCUSR and mode 12 still override them, settle preserves modes 12/1001, focused blinking redraws twice per second, changing shape under mode 1049 misses the primary screen, and raw cursor enum values must stay aligned across JNI (5256ae2, 77d7f36; d053be24, 39e55b4b)
- **D49** — vt.c detects tmux control-mode DCS 1000p, sends a carriage return to detach and reports the ST end to the service; control mode has no support or retry, DCS parsing adds two stops, and the behavior depends on tmux accepting the blank command (verified with 3.5a/3.7c) (77d7f36; d053be24, 39e55b4b)
- **D53** — The default-enabled volume shortcut reads its preference per press, switches once only when another tab exists, consumes repeats/releases only after switching, ends search and otherwise preserves system volume, with dialogs retaining volume behavior; adb-only tests leave IME/accessibility interception and lost-release state unverified (61df6915; 20137e4c; d053be24, 39e55b4b)

> Full text of D8, D38, D42, D44: `git show 5bd37526030bd7d7f70d048c38917b27d83f8c4b:.agents/decisions/android/terminal.md`

- **D8** — TerminalService owns view-independent VtSessions with pump/writer/waiter threads, starts shells after a view supplies the grid and restores queued screen/messages first, uses consoleOpen rather than the retained console number for kill routing, and attaches one activity VtView; Termux is removed, builds require Zig/libghostty-vt, focus highlighting is off, and real devices, 16 KB pages and CJK IMEs remain unverified (6ffb912, b38d29c; 62f6092 and f77b591 (drags, double taps and edge-aware handles since added, D25 and D34); d89b5fa (the bell since wired, D36); 6560af6 (`consoleOpen`, for a bug d9e1f0c recorded); ddbfb9b (triple taps and rectangles, D40); 600700b (snapshots, D44), 39e55b4b)
- **D42** — TermGuard schedules compression after activity or restored-page reads with 250 ms quiet time, a 5 s maximum wait and incremental locked steps 1 ms apart, while memory trim runs a full pass and NULL transcripts preserve the prior copy; constant output can take the lock for 5 ms, virtual memory stays reserved, compress_touched/transcribed and guarded locking must track every read/write, and 16 KB devices and battery cost remain untested (3f45ad0, 39e55b4b)
- **D44** — Changed terminals save version-tagged snapshots up to 16 MiB with 64 KiB continuation tracking, restore through shared options and settle to the primary screen with program modes, Kitty flags, links and title reset, and fall back to transcripts on a version mismatch; upgrades lose rich restoration once, settle must track new modes, same-version compatibility is not guaranteed, and image/bash/device restoration remains untried (600700b, 172be7c, 39e55b4b)

> Full text of D57, D59: `git show ec9ad94b862479935821fbfad2affa7bbdba355e:.agents/decisions/android/terminal.md`

- **D57** — The default-off overflow checkbox above Settings persists FLAG_KEEP_SCREEN_ON for every tab across launches, independently of service screen-off policy, with higher visible-terminal power use and vendor behavior and accessibility still unverified. (5d82c4c3; d053be24; 39e55b4b)
- **D59** — Construct TerminalLayout and TerminalLinks after dynamic colors and assign them before attaching the root, leaving insets and IME animation with Layout, routing and its toast with Links, and lifecycle, session detachment and destroyed-activity checks with MainActivity, with device navigation and IME regressions still unverified. (b58c6494; d053be24; 39e55b4b)

> Full text of D3, D19, D30, D46, D50, D55, D58, D61, D64, D65, D68: `git show c4db5db249c93e2e122d88ef60153f67c94a1f62:.agents/decisions/android/terminal.md`

- **D3** — License attribution ships as checked-in offline static catalog and HTML assets (packaging in `android/build`, reader in `android/licenses`), requiring manual synchronization on dependency and bundled-package changes (round 192; b38d29c; bd580227, 9c6c51a7; d053be24; 60790c14; 39e55b4b)
- **D19** — Tab numbers use 14 dp matching list titles without following system font scale, while dialogs, menus and toasts follow font scale; multi-digit numbers and OEM fonts need visual verification (4aa2abf, 6254c6a8; 39e55b4b)
- **D30** — `VtView` drives View's fading scroll bar from frame-header state and flings with `OverScroller` (stopped by any touch/input/focus/tab change), with `vt.c`/`VtFrame` kept in lockstep and wheel-event flings untested (c7e849d; 49e8b08)
- **D46** — Touch scrolls by pixels using one below-viewport overscan row (header byte 58) and settles in 150 ms, `AXIS_HSCROLL` sends mouse buttons 6/7, library/unknown logs share a 20/s cap and KAM stays ignored; pixel and sideways scrolling remain unverified on devices (5256ae2)
- **D55** — Settings binds `MaterialSwitch` via standard AndroidX Preferences while licenses keep a separate component row in the shared page frame, with license navigation and theme recreation unverified on device (55be399, d35669e1, f8822b8b; 20137e4c; bd580227; d053be24; 39e55b4b)
- **D58** — `LicenseCatalog` opens `LicenseActivity` as a dedicated offline WebView reader with relative scroll restoration and Custom Tabs for HTTP(S) links (now owned by `android/licenses`), with renderer recovery, zoom and tablets needing device coverage (bd580227, 9c6c51a7; d053be24; 39e55b4b)
- **D61** — `EXPORT_LOGS` requires fresh generation-bound authentication before collection and handoff, permits only the prepared save across the picker and suppresses auto-unlock on returning resume (now owned by `android/privacy`), with real biometrics unverified (c7309c0c, 9c6c51a7; d053be24; 39e55b4b)
- **D64** — Tab-bar, search-bar and tab-list clicks request `KEYBOARD_TAP` before acting and successful volume-key switches afterward, leaving programmatic/Ctrl+Tab switches silent and physical/vendor feedback unverified (8c5f43fb; 39e55b4b)
- **D65** — `TabListView` keeps `DefaultItemAnimator` while nonempty `DiffUtil` payloads perform partial content binds and empty payloads force full binds, with rapid closes and shrinking viewports still needing verification (3cdebc8f; 39e55b4b)
- **D68** — Short Settings summaries omit trailing periods, separate clauses with commas, use `HOME` in file-access copy and spell out volume directions while explanatory prose keeps punctuation, with device wrapping unverified (84866dc1, 5bd37526; 39e55b4b)

> The earlier pins for D26, D38 and D50 preserve their pre-update wording. All three entries now appear in full detail below.

> Full text of D12, D31, D60, D67, D70 and D71: `git show 44857822d009281d401464f940c755961582312e:.agents/decisions/android/terminal.md`

- **D12** — Extra keys act with haptics on release, send only presses, repeat arrows every 80 ms and use taps for one-shot modifiers and holds for locks, with modifier, link and import toasts preserved separately from tab-title tooltips whose focus and privacy behavior still needs device checks. (c3c3b38, ba60e25, 655d37ec, 39e55b4b)
- **D31** — Without mouse tracking, a tap opens an OSC 8 link or detected web URL and a long press offers Open link for supported HTTP(S), mailto and provider-gated file links, with HTTP(S) using unpinned browsable Custom Tabs and missing-handler feedback, while guest browser requests require focus and acknowledge only launch acceptance, leaving App Links, alternate handlers and OAuth completion to verify on device. (1cc504b, d8dfedb2, 8e211142, d053be24, 39e55b4b)
- **D60** — The android/privacy gate retains process-local unlock and prompt generations, protects activity and dialog windows behind a scrollable shield, and locks on last stop or screen-off, while a paused page can remain visible, protected operations are denied, workloads continue, the gate provides no storage encryption and biometric, multi-window, credential and Back behavior need device checks. (f61072f3, 9c6c51a7, d053be24, 39e55b4b)
- **D67** — Keep en, zh-CN, zh-Hant, ko and ja resources in matching feature order with locale-specific punctuation and plurals, Taiwan terminology for zh-Hant, translated Privacy policy labels and one non-translatable Telegram name, preserving system-language selection on Android 11–12 and the Android 13+ declaration in android/build D2, with native wording, accessible layouts and language/tab restoration still to verify. (e406fc21, 5bd37526, 39e55b4b, 5f950434, 5b213f09)
- **D70** — In all five locales, keep the detailed activity error and a separate short `start_failed_title` for the notification with the reason in its body, use running-policy text for privacy, and keep the retired `privacy_running` and `run_notification` strings out of translations, with device typography still to verify. (c7e338a5, c97b00bf)
- **D71** — Keep “Vulkan GPU” non-translatable, translate the summary, unavailable state and both confirmation messages in all five locales, and reuse `restart_title` and `restart`, with native-speaker device review outstanding for languages other than English and Chinese. (b605a0a3)

> Full text of D5, D7, D14, D15, D18, D20, D25, D32, D39, D40, D43, D48, D54 and D56: `git show 2c2bd7fe30adf6cee669991b3cea64e6d55bc048:.agents/decisions/android/terminal.md`

- **D5** — `libghostty-vt` 1.0.0 runs natively per tab with a pump thread writing replies and dirty-row frames rendered evenly in JetBrains Mono (mode 2027, 1 s sync output), keeping `vt.c`/`VtFrame` and `VtKeys` in lockstep and checking `void *` option types on upgrades (394aecf; 0478dd5; 172be7c; 49e8b08 (the frame's reader moved to `VtFrame`))
- **D7** — Selection, `ghostty_terminal_paste` (preview on REJECTED), mouse/wheel/mode 1007/mode 1004, Kitty key releases/modifiers and multi-line IME paste go through libghostty-vt under the tab lock, taking fresh grid refs per call while unpopped Kitty flags can leave shells in CSI u (ee830a0; 62f6092 (mouse tracking and double taps replaced by D25); f77b591 (handles at the edges, D34); ddbfb9b, 48982fe (lines, rectangles and the gesture, D40))
- **D14** — Extra keys switch to one 16-column 32 dp row (45 dp min, remainder in SYM; main order `ESC TAB / - ↑ ↓ ← → HOME END | ~ CTRL ALT SHIFT SYM`, SYM long press for F1–F12/PGUP/PGDN) at width >= 600 dp or landscape height <= 480 dp and keep two rows elsewhere, cancelling pending presses and resetting scroll on layout change with device touch/TalkBack/rotation unverified (883e652, 969e714, 394cd83, d70ee01, a8bdaa2, ed8c208a, b79baa10; 20137e4c; d053be24; 7690ee7f; eae9a4b2; 39e55b4b)
- **D15** — SYM swaps scrolling keys to ASCII symbols (`$`, `*`, `&`, `;` replacing duplicate `/`, `-`, `|`, `~`; `%` fixed in two-row mode and after `&` in single-row mode), relying on view-removal touch cancellation with `android/keys` D2 history and device interaction unverified (2c024c1, d70ee01; 34df148a; d053be24; 7690ee7f; 5576cc1d; 39e55b4b; 7c3725c1, 718d7f26, d3723ec7)
- **D18** — The 32 dp numbered tab bar keeps busy-tab close confirmation, current-directory new tabs, Find/Clear/Reset/Settings and close-other/all actions, selects the following (or preceding last) tab on close, offers optional `⧉` list (D63) and `android/tabbar` D3 tooltips, with unmarked shells still busy and compact targets/OEM fonts/tooltips needing device checks (a8bdaa2, 1eac62e, 7c35183; 6c5f921 (closing at the prompt and new tabs' directory); ddbfb9b, 600700b (Find, Clear screen and Reset terminal in ⋮); 34348eda; 655d37ec; 39e55b4b)
- **D20** — Containers draw a rounded 16 × 1 dp selected-color bar 4 dp below baseline via `ExtraKeysView.drawIndicator` under the current tab, locked modifiers and active SYM while one-shot modifiers use color alone (`android/keys` D3, `android/tabbar` D4), requiring container invalidation and assuming no descenders with only API 34 emulator verification (d48dd10; 71e94b55)
- **D25** — Under mouse tracking (Shift overrides), long press selects and drags left-button while mice/touchpads send buttons, hover and deduplicated motion; otherwise mice use libghostty-vt pointer selection (double/triple/Ctrl/Ctrl+Alt/Shift, right-click menu, Ctrl+click links, plain click moves prompt cursor/shows IME) while touchpad swipes/pinches stay finger gestures, with Android 11–13 touchpad classification, raw JNI gesture enums and mode-1003 scroll-back jumps verified only via uinput mouse on API 34 (62f6092, 77d7f36)
- **D32** — Kitty graphics accept direct transmissions up to 32 MiB per screen (file/shm return `EINVAL`), decode PNG via Wuffs under the tab lock, send 64-byte headers/56-byte placements for per-generation Bitmaps and leave the Glyph Protocol off, keeping `vt.c`/`vt.rs`/`VtFrame` in lockstep with real devices, tmux placeholders and full 32 MiB stores untried (fcf4c93, c510bee; d89b5fa; 8811c32; 49e8b08 (read by `VtFrame`))
- **D39** — OSC 9;4 and up to 64 OSC 7501 records per tab follow foreground-group ownership (`kernel/tty` D22), drop non-done/error state on group change (done/error on view), render via `ProgressLine` (`Ui.line()` 1 dp, jumping immediately on equal non-null reports) and background tab bars/dots/notifications (`android/service` D21) while XTGETTCAP TN answers `xterm-256color`, keeping `AppineVtEffects`/`RawEffects` aligned with real programs/devices untried (22c8ab0; 37fa3f17)
- **D40** — Without mouse tracking, double/triple taps and long presses start libghostty-vt's selection gesture (word/line with prompt boundaries), finger drags extend through the gesture, handles use `select_to`, the menu toggles linear/rectangular and Shift+navigation adjusts selection, depending on libghostty-vt untimed presses/behaviour tables with only emulator `sendevent` testing (ddbfb9b, 5256ae2, 600700b, 48982fe)
- **D43** — Prompt marks drive `VtSession.busy`, Ctrl+Shift+Up/Down prompt jumps on the primary screen, menu Select output, `consoleCwd` (taking BKL) for new tabs and C-to-D command timing (`android/service` D21) while OSC 7 stays unwired, with libghostty-vt clearing prompt rows on resize and Debian bash/real devices/TalkBack untried (6c5f921, 5256ae2; a7d8c9f5; a809c5a8; daab4446; 7aa817af (child-module refinements); 20137e4c; d053be24; 39e55b4b)
- **D48** — OSC 133;A `prompt_click` sends arrows or Kitty SGR on taps, `password_input` switches cursor style 4 to a padlock (polled every 200 ms while visible, `kernel/tty` D23) with password-mode IME restarts, and frame byte 59 maps OSC 22 pointers (hand over links) via `onResolvePointerIcon`, keeping the frame format aligned with API 34-only pointer checks and CJK IME/hardware keyboard restarts untried (2b04a43; a809c5a8; daab4446 (child-module refinements); 20137e4c; d053be24; 39e55b4b)
- **D54** — Shared `TabMarks` renders progress, dots and TalkBack text for both tab bar and identity-matched list snapshots while containers keep redraw scheduling and bar animations, preserving Kotlin property-initializer order, report precedence and hide cleanup with TalkBack/OEM fonts needing device checks (807e9ba1, 20137e4c, d053be24, d729eaf1; 39e55b4b)
- **D56** — Settings labels distinguish login choices from username summaries and writable home from read-only system files behind the shared access gate, keep Tier numbers and screen-off notification state, add project/version labels and offer "Paste as is" or "Drop trailing newlines", preserving placeholders with final copy/vendor fonts/large scales needing visual checks (b2f96a63, 75123eef, cf4f5e20, 1e5de64e; 20137e4c; d0a74e94, 0b3c5d8a, d0ddf170, 6f5be4da; d053be24; 39e55b4b)

## Active (full detail)

### D13: The terminal follows the selected theme and blends controls against its background

- **What**: Apply Material 3 dynamic colors before building the terminal UI under D50’s theme choice, match chrome and system bars to the selected terminal background, and blend `colorOnSurfaceVariant` labels 40% toward that background and selected `colorPrimary` labels or indicators 25% toward black in light mode or white in dark mode.
- **Why**: Matching the grid and chrome avoids a flash before the first frame, while the two blends distinguish ordinary and selected controls in either theme.
- **Tradeoffs**: Light mode uses Catppuccin Latte Base and Text beneath dynamic Material dialogs and menus, with ordinary light labels near 3.02:1 contrast and ended tabs or disabled import at 38% opacity near 1.45:1.
- **Watch out**: Preserve secure FragmentActivity windows, framework tint attributes, primary-colored selection handles and D20’s hand-drawn indicators, and check small labels, system-bar icons, IME insets and AppCompat menus on OEM palettes and Android 11’s baseline purple.
- **Source**: 55be399, 97707b7, d16025a; 883e652, d48dd10; f61072f3; 0709982; d053be24; 4c639565; 39e55b4b; 71e94b55, 4976b6f2, 3ddcc3bb, 6bf21519, 934a0e9a

### D4: The terminal activity coordinates controls with separate view and import owners
- **What**: android/terminal owns MainActivity, TerminalLayout, TerminalLinks, NotificationPermission, BatteryOptimization, LocalNetworkPermission, SearchBarView, Ui.kt and shared resources; tab controls belong to android/tabbar, extra keys to android/keys and retained imports to android/file-import, alongside the existing privacy, license and terminal implementation modules.
- **Why**: Separating independently maintained subsystems makes the oversized parent map practical to read and maintain.
- **Tradeoffs**: Cross-boundary work follows child maps, while shared page/string/theme resources and Ui.showPrivate remain here and historical decisions retain parent tags and IDs.
- **Watch out**: Preserve final input and clipboard checks, explicit shared-file exclusions and the distinction between frame-driven search highlights and view overlays; these pre-split qualifications remain discoverable through the child maps and are not resolved by the ownership split.
- **Source**: 12c4afa, d42013d (file list since updated by 394aecf, 6ffb912, b38d29c, d965886 and 4311150; map fully refreshed in d9e1f0c; debts since closed by 22c8ab0, ddbfb9b, 3f45ad0, 600700b and e12f560); b58c6494, 165b5f99, 9c6c51a7, 9015b244, 81f60bef; d053be24; 60790c14; 39e55b4b, 7a931d97, 43a93c0a, 0e3bd4c3

### D36: Bells, OSC 52 clipboard writes and reads, OSC 9/777 notifications and cursor blinking are wired
- **What**: vt.c records effects during `feed` (a bell count, the last clipboard write as text/plain up to 256 KiB or a clear, the last notification's title and body up to 4 KiB, and OSC 52 reads, found by stopping at OSC boundaries), the pump takes them after each read (`appine_vt_take_effects`) and calls `VtSession.onBell`, `onClipboard`, `onNotification` and the clipboard-read path (routed by android/service D19), a read from the tab in front is asked about in `MainActivity` and answered through the tab's writer in Ghostty's form (empty when denied), `VtView.bell` vibrates with the REJECT haptic at most every 100 ms, the cursor blinks every 500 ms while the terminal's cursor blinks (D47) and the view and window have focus, and `MainActivity` shows the tab a notification names (`EXTRA_TAB`) once bound. A resumed, focused and unlocked activity claims one session batch before reading a clipboard preview, rechecks authorization on acceptance and resolves a dismissed active prompt with an empty reply.
- **Why**: Programs' bells, OSC 52 writes and reads, OSC 9/777 notifications and blinking cursors were ignored though libghostty-vt reports them and Ghostty asks before a read, so copying from tmux or neovim and noticing a CLI waiting for input in another tab were impossible.
- **Tradeoffs**: Several notifications in one read keep only the last; only text clipboard contents are supported, and a write over 256 KiB is denied rather than cut; an unclaimed background read can wait up to the session deadline, and OSC 5522 reads and Kitty paste events stay refused; bells and notifications pass through the main thread's queue.
- **Watch out**: The effects struct is shared by vt.c and vt.rs and must change on both sides; any app write that can end a program's string must clear vt.c's `osc_open`; the vibration depends on the system's touch-feedback setting; real devices and Android 11 and 12 were not tried.
- **Source**: d89b5fa (with android/service D19); 90911a2, 600700b (clipboard reads), d10f2973, f3d226d5, ab417943

### D41: The scrollback is searched from a bar in the tab bar's place, with matches marked in the cells and on the scroll bar
- **What**: `SearchBarView` stands in for `TabBarView` (Find in ⋮ or Ctrl+Shift+F; Enter or ↑ for older, Shift+Enter or ↓ for newer, nothing selected until a step; AndroidX Back, ×, Esc or another tab closing it, the last text kept); vt.c drives one `GhosttySearch` from `appine_vt_frame` for at most 4 ms per frame, marks the viewport's matches in cell attribute bits 14–15 with the count in the header and steps back to the selected match's place after a resize, and `appine_vt_search_rows` gives the matches' rows for 2 dp marks under the scroll bar's thumb, taken again when the count or the selected match changes or every 500 ms while frames change. Focused search consumes extra-key editing and navigation locally, with Escape closing search, arrows stepping matches or moving the selection, and the privacy gate checked first.
- **Why**: There was no way to find text in the scrollback, though libghostty-vt searches the screen and scrollback and lists every match.
- **Tradeoffs**: The tab bar is hidden while searching, so Ctrl+Tab or enabled volume-key switching ends the search; the focused search field consumes extra keys; a resize with a match selected blocks on finishing the search; vt.c keeps a copy of all matches (about 64 bytes each) while searching, and marks may lag a pruned scrollback by up to 500 ms.
- **Watch out**: The frame format changes in vt.c and `VtFrame` together; reselecting by place could pick another match if a resize changed which exist; libghostty-vt's search (case-insensitive for ASCII only) may change with an upgrade; the Android 16 Back path is untried on a device; native tooltips, permission banners and the search field inherit disabled fallback line spacing from the terminal theme, and the count uses 14 dp labels, risking tall-glyph clipping and less input width on narrow screens.
- **Source**: ddbfb9b, 48982fe; 49e8b08 (read by `VtFrame`); 61df6915; dfbf8eab; 5e1f851d; 20137e4c; f61072f3; d053be24; 39e55b4b; b5303dd3, 5fed6c24

### D62: The file button imports copies into the resolved login home

- **What**: The @ action picks documents for a retained import that assigns login ownership and sanitizes and numbers colliding names in the resolved login home and becomes Stop during copying, while the resumed, unlocked activity presents results and rechecks privacy before copying shell-escaped paths without a newline.
- **Why**: CLI users need a direct file picker and usable paths to the imported copies.
- **Tradeoffs**: The target follows the login account independently of tab cwd or effective user, and completed files survive cancellation or process death even though a pending batch cannot resume after process death.
- **Watch out**: A provider can outlive cancellation without holding the rootfs lock, so keep publication with android/file-import, show completed paths in monospace after a blank line and verify cloud or vendor pickers.
- **Source**: 165b5f99; d053be24; 39e55b4b, f495f2cc

### D63: A title list overlays the complete terminal content column

- **What**: TabListView renders session-identity snapshots in a RecyclerView overlay using the terminal background with 32 dp rows and at most ten visible rows, layered after the terminal/keys/banner column under the separate top bar; disabling its button removes the reserved margin, closes the list and reveals the current tab after layout.
- **Why**: Titles and status need to be accessible without sacrificing terminal focus or allowing bottom keys to cover the list.
- **Tradeoffs**: The list covers content, uses the shared selected color for list labels (android/tabbar D4), ellipsizes titles and temporarily hides covered controls from accessibility; taps on exposed keys dismiss it without sending input.
- **Watch out**: Preserve focus, close policy and unclipped IME-translated keys; animation clipping, TalkBack and live split-screen dismissal remain incompletely verified.
- **Source**: 34348eda, 5c49c5a7, 562f2d78, 4918eabc; 39e55b4b; 71e94b55, 4976b6f2

### D66: Notification authorization is explicit and the banner can stay dismissed

- **What**: A start-aligned 32 dp banner uses 14 dp text, 10 dp horizontal padding and a separate accessible close button with fallback line spacing disabled and shared button styling, persists dismissal independently of attempts, and shares NotificationPermission with Settings while preserving privacy checks, Android 13+ request-once behavior and settings fallback.
- **Why**: Users should choose when to authorize notifications and be able to reclaim terminal space afterward.
- **Tradeoffs**: Dismissal survives permission revocation, upgraded installations without request history may go straight to settings, and disabled individual channels do not trigger the banner.
- **Watch out**: Keep notification request history in the original MainActivity preference file when sharing the runtime launcher and request-once helper with local-network access, refresh on results and resume, and check Android 11–12, vendor settings, fallback navigation, TalkBack and spacing on devices.
- **Source**: f61072f3, 4918eabc, ce38e763; 39e55b4b, 0e3bd4c3

### D69: The terminal can request a battery optimization exemption

- **What**: Show a 32 dp banner below notifications while the exemption is missing, check the privacy gate on tap, launch the system request and remember dismissal separately.
- **Why**: Background command users need a discoverable way to request unrestricted battery use.
- **Tradeoffs**: Each visible banner costs 32 dp, up to 96 dp with notification and local-network prompts on Android 17+, and Settings provides another route after dismissal.
- **Watch out**: Vendor confirmation dialogs and missing-handler behavior still need device checks.
- **Source**: 7a931d97, 0e3bd4c3

### D11: Desktop shortcuts open, close and cycle tabs
- **What**: Ctrl+Shift+T, Ctrl+Shift+W, Ctrl+Tab and Ctrl+Shift+Tab open, close and cycle tabs, listed by `onProvideKeyboardShortcuts`. Ctrl+Shift+W and single-tab close controls now share the running-tab confirmation.
- **Why**: Hardware-keyboard users had no keys for tabs.
- **Tradeoffs**: Programs no longer receive those four key combinations.
- **Watch out**: The shortcuts are untested with real keyboards and with IMEs that take Ctrl combinations.
- **Source**: 2af55e2 (its swipe and renaming removed in 1eac62e), 71790fde

### D72: Focus events target the session that generated the change

- **What**: Write the mode-1004 event to the supplied running session after checking the privacy gate.
- **Why**: Switching tabs can change the current session before focus-out is sent.
- **Tradeoffs**: The host callback carries session identity.
- **Watch out**: A locked activity must suppress focus bytes.
- **Source**: ae1e05e0

### D38: Scrollback and clipboard limits apply in both terminal palettes

- **What**: Cap scrollback at 10,000 lines or 10 MiB, use theme-matched foreground and background defaults with a foreground-colored cursor, advertise DA1 capability 52 when clipboard writes are allowed, and reject any OSC 5522 representation over 1 MiB.
- **Why**: Explicit colors support queries and reverse video, while separate limits bound retained history and clipboard buffering.
- **Tradeoffs**: Wide grids retain fewer lines, oversized writes fail in full with `EFBIG`, OSC 12 defaults to the foreground, and a full reset preserves OSC 10–12 color overrides.
- **Watch out**: Keep pre-frame colors aligned with the native grid (white on black in dark mode, `#4c4f69` on `#eff1f5` in light mode) and account for the 3.5–10 MiB per full tab reclaimed by D42 compression, measured on macOS only.
- **Source**: b5980ae, 90911a2, 755a96b, 39e55b4b, 4976b6f2, 6bf21519

### D50: Activity recreation preserves the selected tab and applies only the requested night mode

- **What**: Follow system by default or override only `uiMode` in an empty configuration for forced Dark or Light, and recreate on choice changes or a system night-bit change while following system.
- **Why**: Limiting the override keeps handled rotation and window dimensions live, while checks on start before binding, resume, configuration and settings changes catch split-screen updates.
- **Tradeoffs**: Density changes still recreate the UI and drop transient state such as an open clipboard prompt, font size survives in `font_size_dp` after migrating old pixels at current density, and an early `onStart` recreation needs a binding guard.
- **Watch out**: At creation read `EXTRA_TAB` only on a fresh non-history launch, otherwise prefer the activity’s current tab, service current tab, restored focus and last tab in order, and verify rotation, split-screen, clipboard-prompt dismissal and system-bar icons on device.
- **Source**: e12f560, 4976b6f2, 3ddcc3bb

### D73: Listen notifications localize the connection prompt and port mapping

- **What**: Use a short connection prompt in all five app languages and let each translation place the parenthesized port mapping beside the endpoint.
- **Why**: Readers need to see which address to enter on another device.
- **Tradeoffs**: Long addresses and port mappings can wrap on a narrow notification.
- **Watch out**: Preserve the endpoint placeholder and the guest and phone port arguments in each translation.
- **Source**: 118e3d96

### D74: The Port mappings dialog shows Linux ports first and can copy the phone’s LAN IP

- **What**: Open Port mappings above Settings to show a fresh snapshot with protocol and Linux port → phone port on each row, placing the available LAN IP once above nonempty rows and dismissing after Copy IP.
- **Why**: Users can look up a known Linux service port and the phone address after its listen notification disappears.
- **Tradeoffs**: Users reopen the dialog to refresh it or consult the rows after copying, and individual services may be unreachable at the displayed IP.
- **Watch out**: Keep the positional port arguments aligned in every locale, discard callbacks after dismissal or service replacement, and recheck privacy before copying the displayed IP.
- **Source**: 46f3f5e5, 4d52a6b9, 09abc97f

### D75: Package-source choices and replacement prompts use shared translations

- **What**: Localize the four preset names, custom state, replacement confirmation and errors in the shared resources for all five app languages.
- **Why**: The picker must identify the selected preset and show which guest file a replacement will overwrite.
- **Tradeoffs**: Each new preset needs a label in every locale.
- **Watch out**: Keep the preset and destination-path placeholders intact in translations.
- **Source**: b7f8f58f

### D76: Local-network access requires an explicit permission action on Android 17 and later

- **What**: On API 37+, show a dismissible 32 dp banner below battery usage when `ACCESS_LOCAL_NETWORK` is missing and let an unlocked tap in the banner or Settings request it once, opening app details on later attempts.
- **Why**: Guest sockets use Appine’s network grant, and an explicit tap lets users choose when to see the system prompt.
- **Tradeoffs**: LAN peers remain unavailable until access is granted, and three visible permission banners can take 96 dp.
- **Watch out**: Keep request history separate from dismissal in MainActivity preferences through the shared `requestPermissionOnce` helper, refresh on result and resume, and verify the API 37 dialog, fallback, three-banner layout and translations on device.
- **Source**: 43a93c0a, 0e3bd4c3

### D26: The terminal clears the cutout and bottom mandatory gesture zone while extra keys follow the IME

- **What**: Pad `TerminalLayout`'s root with `systemBars() | displayCutout() | ime()` without clipping, floor only the bottom edge with `maxOf(room.bottom, mandatorySystemGestures().bottom)`, and translate extra keys along the IME's `WindowInsetsAnimationCompat` (`DISPATCH_MODE_STOP`) without altering `ExtraKeysView` touch handling or `keysFollowIme`.
- **Why**: Edge-to-edge windows can reach into display cutouts in landscape, and under gesture navigation `navigationBars().bottom` is often shorter than the bottom swipe-up gesture strip (or zero when the pill is hidden), leaving extra keys inside the home/recents trigger area.
- **Tradeoffs**: Reclaims slightly less terminal height when the IME is hidden under gesture navigation (typically ~8 dp, or ~24–32 dp with a hidden pill) and adds a black cutout strip in landscape, while adding zero extra padding when the IME is open or under 3-button navigation and letting root children draw into bar room.
- **Watch out**: OEM ROMs such as HyperOS may report `mandatorySystemGestures().bottom` equal to a thin navigation bar, any other view meant to follow the IME needs its own translation, and gesture-pill visible/hidden clearance, OEM cutouts and non-Gboard IMEs still need device verification.
- **Source**: cee87ba, 49c99c9f

### D77: The default English keyboard hint applies to both the terminal and the search bar

- **What**: Sync `Settings.englishKeyboard` to both `layout.screen` and `layout.searchBar` in `MainActivity.onSettingsChanged()`, update `SearchBarView.setEnglishKeyboard(on)` to set `field.imeHintLocales` directly with early return and `InputMethodManager.restartInput(field)`, and localize the title and on/off summaries across all five app locales.
- **Why**: Applying the English keyboard preference consistently to both the terminal and its find bar matches user expectations while keeping five-locale copy honest about IME dependence.
- **Tradeoffs**: Users searching CJK output in the find bar receive the same English default hint when enabled, though manual IME language switching remains available.
- **Watch out**: `EditText.setImeHintLocales` depends on the active IME honoring `EditorInfo.hintLocales`.
- **Source**: 30970360

### D78: Full-screen status hosts backup progress, finalizing copy, and a softer cancellable button

- **What**: Extend `TerminalLayout.showStatus` with an optional `LinearProgressIndicator` (`statusProgress`) and `OutlinedButton` (`statusCancel`, styled with `colorOnSurfaceVariant` text, `colorOutlineVariant` stroke, and 24 dp top margin), wire `MainActivity.onProgress` to `service.backup` gating `onCancel` on `bk?.takeIf { it.canCancel }`, and localize backup UI, error, and `backup_finalizing` strings across all five app locales.
- **Why**: After Settings finishes on backup confirmation, `MainActivity` needs determinate progress and a muted, accessible Cancel action that disappears once uninterruptible finalizing begins.
- **Tradeoffs**: Reuses the full-screen status container rather than adding a separate activity, and lower-contrast outline/text reduces button prominence relative to default primary styling.
- **Watch out**: Keep `TerminalService`'s 150 ms UI progress throttle to avoid excessive layout passes, and verify button contrast on Catppuccin Latte (`#eff1f5`) and pure black (`#000000`) under varied dynamic palettes plus non-English/Chinese `backup_finalizing` translations on device.
- **Source**: 7c8c57c9, 0e8b2b24

### D79: Toast-flagged service notices use privacy-aware long toasts with concise backup copy

- **What**: Dispatch toast-flagged `TerminalService.Notice` values in `MainActivity.onNotice` through `showToast(..., long = true)` (inheriting privacy-lock suppression and `onPause` cancellation), condense `export_backup_message` and `import_backup_message` into single paragraphs, and strip trailing periods from single-sentence backup and mirror toasts across all five app locales while retaining punctuation on multi-sentence toasts.
- **Why**: Backup outcomes should surface as non-blocking privacy-aware toasts, backup confirmation copy needed to match sibling Settings dialogs, and single-sentence toasts needed consistent punctuation.
- **Tradeoffs**: Long backup error messages shown as toasts auto-dismiss after `Toast.LENGTH_LONG` rather than waiting for dismissal, though full traces stay in `Diagnostics`.
- **Watch out**: Non-English/Chinese translations (`zh-Hant`, `ja`, `ko`) and long backup error toast wrapping still need native-speaker and physical-device visual review.
- **Source**: 8ec2095f

### D80: Intercepted shortcuts use a key set and search/clipboard helpers preserve Unicode code points

- **What**: `MainActivity` tracks intercepted shortcut, Escape-dismissal, and volume-switch key codes in a `HashSet<Int>` (`shortcutKeys`, cleared in `onPause`) and intercepts `KEYCODE_ESCAPE` while `searchBar.isVisible`, while `SearchExtraKeys` steps and deletes by Unicode code point, `truncatePreview` avoids splitting UTF-16 surrogates, and `confirmClose`'s stale comment is removed.
- **Why**: A single `0` (`KEYCODE_UNKNOWN`) sentinel swallowed idle unknown releases and leaked unmatched releases across overlapping shortcuts or search Escape, while UTF-16 indexing could split surrogate pairs in search editing and clipboard previews.
- **Tradeoffs**: Retains one small `HashSet<Int>` per `MainActivity` instance instead of a single primitive key field.
- **Watch out**: Any future intercepted key press in `dispatchKeyEvent` must register its key code in `shortcutKeys` so its matching release is also swallowed before reaching Kitty key reporting.
- **Source**: 0dbe5b03

### D81: MainActivity auto-opens DisplayActivity on first window and wires the tab-bar display switcher

- **What**: `MainActivity.onDisplayWindowsChanged` launches `DisplayActivity` only on `0 -> >0` window transitions while the activity is resumed and unlocked, and wires the conditional tab-bar switcher (`openDisplay`) to enter graphical sessions.
- **Why**: Users launching a graphical app from the terminal get immediate entry without cluttering the tab bar when no Wayland windows are open.
- **Tradeoffs**: Launches while Appine is backgrounded or privacy-locked do not steal focus and wait for the user to tap the tab-bar switcher once back in the foreground.
- **Watch out**: Multi-window and split-screen layouts where `MainActivity` stays resumed while launching `DisplayActivity` still need tablet and foldable verification.
- **Source**: de5bb148

### D82: Graphical display controls and setting labels are localized across all five app locales

- **What**: Keep shared `res/values*/strings.xml` translations across `en`, `zh-CN`, `zh-Hant`, `ja`, and `ko` for graphical display UI controls (switcher, toolbar toggle, touchpad/direct-touch mode, keyboard toggle, window switcher, untitled fallback, and HiDPI scale picker) and the shortened `settings_gui` (`Graphical display`) and `gui_summary` (`Experimental; run Wayland apps`) setting copy.
- **Why**: Display controls and the experimental setting need consistent five-locale labels matching neighboring Debugging preferences without repeating "graphical" and "Wayland".
- **Tradeoffs**: Adds new display strings across five locale files and keeps `gui_summary` focused on Wayland apps rather than naming `appine-x11` or Xwayland.
- **Watch out**: Missing locale entries fail `lintDebug` under `warningsAsErrors = true`, and non-English/Chinese translations (`zh-Hant`, `ja`, `ko`) plus large-font wrapping still need native-speaker and device review.
- **Source**: de5bb148, 9de424ff, 23a6ba8d, 15cc0def

### D83: `GPU dma-buf` stays untranslated while its Debugging copy is localized across all five locales

- **What**: Mark `settings_gpu_dmabuf` (`GPU dma-buf`) `translatable="false"` and localize `gpu_dmabuf_summary`, `gpu_dmabuf_requires_gpu`, `gpu_dmabuf_enable_message`, and `gpu_dmabuf_disable_message` across `en`, `zh-rCN`, `zh-Hant`, `ja`, and `ko`.
- **Why**: The Debugging preference and its restart dialogs need concise, consistent five-locale copy while keeping the technical `GPU dma-buf` title untranslated like `Vulkan GPU` (D71).
- **Tradeoffs**: The technical term `dma-buf` remains in English across every supported locale.
- **Watch out**: Non-English/Chinese translations (`zh-Hant`, `ja`, `ko`) were verified with Android Lint only and still need native-speaker device review.
- **Source**: 9a7d20f6

## Superseded

- ~~D1: Termux's terminal libraries are vendored, with `TerminalSession` rewritten around a PTY interface~~ → replaced by **D8** in b38d29c (2026-11-04)
- ~~A `Session` interface over Termux and libghostty-vt tabs, the kind chosen by `VtNative.available` (6ffb912)~~ → replaced by **D8** in b38d29c (2026-11-04)
- ~~The libghostty-vt terminal as a debug-only `VtActivity` next to the Termux tabs (394aecf)~~ → replaced by **D8** in 6ffb912 (2026-11-04)
- ~~Wide glyphs are drawn at natural size, centred, and only ever shrunk (D5 in part, 394aecf)~~ → replaced by **D9** in 0478dd5 (2026-11-04)
- ~~The terminal keeps the framework theme as `Theme.Appine.Terminal` so its dialogs and menus keep their look (55be399)~~ → replaced by **D13** in 97707b7 (2026-11-04)
- ~~D10: Narrow windows switch tabs through a count, the current title and a list (e29142d)~~ → replaced by **D18** in 1eac62e (2026-11-05)
- ~~Tabs swiped over the narrow switcher, renamed and closed from a long-press menu, names shown before titles (D11 in part, 2af55e2)~~ → replaced by **D18** in 1eac62e and 7c35183 (2026-11-05)
- ~~Extra keys in two rows of 37.5 dp with PGUP and PGDN and | on a swipe up from - (D12 in part, c3c3b38), then in nine and eight columns with PGUP and PGDN fixed and 1 px lines between keys (883e652, 969e714)~~ → replaced by **D14** in 394cd83 and a8bdaa2 (2026-11-05)
- ~~SYM in the fixed column's top cell, above SHIFT (2c024c1)~~ → replaced by **D14** in d70ee01 (2026-11-05)
- ~~The tab bar and extra keys in the surface container colour (D13 in part, d16025a)~~ → replaced by **D14** in 883e652 (2026-11-05)
- ~~A long press toggles a modifier, locking only from off, and a locked modifier is underlined (D12 in part, c3c3b38)~~ → replaced by **D12** in ba60e25 and **D20** in d48dd10 (2026-11-06)
- ~~The current tab told apart by the primary colour (D13 in part, d16025a), then boxed in a 2 dp outline with a bold number (1eac62e)~~ → replaced by **D20** in d48dd10 (2026-11-06)
- ~~A long press always selects even when the program tracks the mouse, which gets only clicks and the wheel, and there is no double-tap selection (D7 in part, ee830a0)~~ → replaced by **D25** in 62f6092 (2026-11-07)
- ~~Slid tabs cross-fade their numbers (200 ms), and the indicator jumps when another tab is shown (D24 in part, afd086a)~~ → replaced by **D24** in 1c6c1bc and 759d0b4 (2026-11-07)
- ~~No bell (D8's tradeoff, b38d29c), and OSC 52 and cursor blinking among the libghostty-vt features left unwired (D32 in part, fcf4c93)~~ → replaced by **D36** in d89b5fa (2026-11-09)
- ~~OSC 9;4, OSC 7501 and TN among the unwired libghostty-vt features (D4's watch-out and D32, fcf4c93)~~ → replaced by **D39** in 22c8ab0 (2026-11-10)
- ~~No triple-tap or rectangular selection and no search (D4, D7, D8, D25 and D32 in part, 12c4afa, ee830a0, b38d29c, 62f6092, fcf4c93)~~ → replaced by **D40** and **D41** in ddbfb9b (2026-11-10)
- ~~Scrollback compression among the unwired libghostty-vt features (D4's watch-out and D32, 12c4afa, fcf4c93)~~ → replaced by **D42** in 3f45ad0 (2026-11-10)
- ~~libghostty-vt does not advertise Kitty graphics: storage limit 0, frames carrying cells only (D32 in part, fcf4c93, c510bee)~~ → replaced by **D32** in 8811c32 (2026-11-10)
- ~~× asks whenever the tab's shell runs (D18 in part, 1eac62e)~~ → replaced by **D18** and **D43** in 6c5f921 (2026-11-10)
- ~~Clipboard reads go unanswered (D36 in part, d89b5fa)~~ → replaced by **D36** in 600700b (2026-11-10, no SUPERSEDES declared)
- ~~The cursor blinks only while a program asks for it (D36 in part, d89b5fa)~~ → replaced by **D47** in 5256ae2 (2026-11-10, no SUPERSEDES declared)
- ~~A long press selects a word as vt.c's tracked anchor (D7 in part, ee830a0), and word drags go through `anchor_words` (5256ae2)~~ → replaced by **D40** in 48982fe (2026-11-10, no SUPERSEDES declared)
- ~~libghostty-vt 1.4.0 from the Ghostty release, with `VtKeys` numbers from Ghostty 1.4.0's header (D5, 394aecf, 0478dd5), and the snapshot version taken from the Ghostty source's name (600700b)~~ → replaced by **D5** and **D44** in 172be7c (2026-11-11)
- ~~Mouse and touchpad presses always bypass the gestures (D25 in part, 62f6092)~~ → replaced by **D25** in 77d7f36 (2026-11-11)
- ~~android/terminal holds the `Vt*` view and session files, `ConsolePty`, the terminal fonts and the vt.c/vt.rs shim (D4, 12c4afa)~~ → replaced by **D4** in d42013d (2026-11-11)
- ~~Views keep the sizes they were built with after a display size change (D4's watch-out, d9e1f0c)~~ → replaced by **D50** in e12f560 (2026-11-11, no SUPERSEDES declared)
- ~~D14’s lack of page keys~~ → replaced by **D14** in ed8c208a (2026-11-12)
- ~~D41’s Ctrl+Tab-only tab switching during search~~ → replaced by **D41** in 61df6915 (2026-11-12)
- ~~Shared Settings/licenses list_item rows and the Settings-only list_header from 55be399~~ → replaced by **D55** in f8822b8b (2026-11-13)
- ~~D3 build-generated license notices~~ → replaced by **D3** in bd580227 (2026-11-14, cross-module packaging supersession recorded in android/native)
- ~~D4 ownership of license pages and the pre-split privacy implementation~~ → replaced by **D4** in 9c6c51a7 (2026-11-14)
- ~~D13 framework Activity base~~ → replaced by **D13 and D60** in f61072f3 (2026-11-14, implicit compatibility refinement)
- ~~D15 duplicated /, -, | and ~ on the SYM page~~ → replaced by **D15** in 34df148a (2026-11-14)
- ~~D31 plain VIEW handling for HTTP(S)~~ → replaced by **D31** in d8dfedb2 (2026-11-14, implicit refinement)
- ~~D56 system-directory-only labels and outside-home hint~~ → replaced by **D56** in d0ddf170 (2026-11-14)
- ~~The same-activity showPage license transition from d35669e1 retained under D55~~ → replaced by **D58** in bd580227 (2026-11-14, fixed-column sizing has no matching explicit predecessor Decision and remains unresolved)
- ~~Version-specific search Back callbacks from ddbfb9b~~ → replaced by **D41 and D60** in f61072f3 (2026-11-14)
- ~~D4 combined ownership of the newly extracted child modules~~ → replaced by **D4** in 60790c14 (2026-11-15; scope only, inherited implementation decisions remain here)
- ~~D14 two-row-only layout and fixed function-page SHIFT in every window~~ → replaced by **D14** in 7690ee7f (2026-11-15; unchanged for nonqualifying windows)
- ~~The initial main-page order and trailing single-row % in 7690ee7f~~ → replaced by **D14 and D15** in eae9a4b2 and 5576cc1d (2026-11-15; adaptive sizing and modifiers retained)
- ~~D18 title-only access and removal of the list~~ → replaced by **D18 and D63** in 34348eda (2026-11-15; numbered bar and close policy retained)
- ~~The always-visible list button and terminal-only overlay in 34348eda~~ → replaced by **D63** in 5c49c5a7 and 562f2d78 (2026-11-15; banner coverage follows 4918eabc)
- ~~D19 12 dp tab numbers and D54 bar-local status marks~~ → replaced by **D19** in 6254c6a8 and **D54** in d729eaf1 (2026-11-15; dp sizing and bar animations retained)
- ~~D18 title toasts and D12 sharing their activity callback~~ → replaced by **D18, D12 and android/tabbar D3** in 655d37ec (2026-11-16; cross-module replacement, unrelated toasts retained)
- ~~Automatic permission prompting after unlock in f61072f3 and the persistent centered banner in 4918eabc~~ → replaced by **D66** in 4918eabc and ce38e763 (2026-11-15; privacy gating retained)
- ~~English/Simplified-Chinese-only locale coverage in e406fc21~~ → replaced by **D67** in 5bd37526 (2026-11-16; system picker and recreation behavior retained)
- ~~Direct theme colors for terminal controls in D13 and primary-color selection under D20 and D63~~ → replaced by **D13, android/keys D3 and android/tabbar D4** in 71e94b55 (2026-11-17).
- ~~The search field sets fallback line spacing itself under D41~~ → replaced by the terminal-theme setting in **D41** in b5303dd3 (2026-11-16).
- ~~Closing a running tab immediately with Ctrl+Shift+W~~ → replaced by **D11** in 71790fde (2026-11-24)
- ~~D62’s uncancellable import and batch-long rootfs read lock~~ → replaced in **D62** by the stop action and staged provider reads in f495f2cc (2026-11-24, including the android/file-import decision)
- ~~Passing extra keys to the terminal while search has input focus~~ → replaced by **D41** in 5fed6c24 (2026-11-26)
- ~~Phone port first in the Port mappings dialog (46f3f5e5)~~ → replaced by **D74** in 4d52a6b9 (2026-11-28)
- ~~Read-only Port mappings dialog (46f3f5e5)~~ → replaced by **D74** in 09abc97f (2026-11-28)
- ~~D13’s always-dark terminal, D38’s white-on-black defaults in every theme and D63’s always-black list background~~ → replaced in part by **D13, D38 and D63** in 4976b6f2 (2026-11-29, implicit theme change)
- ~~Copy the full configuration and rely on manifest recreation for system night-mode changes (4976b6f2)~~ → replaced by **D50** in 3ddcc3bb (2026-12-01)
- ~~Pure-white light background and black text (4976b6f2)~~ → replaced by **D13 and D38** in 6bf21519 (2026-12-01, implicit for the shared color resources)
- ~~Use unblended Material colors for light-mode controls (4976b6f2)~~ → replaced by **D13** in 934a0e9a (2026-12-01)
- ~~Request local-network permission automatically on resume or privacy unlock (43a93c0a)~~ → replaced by **D76** in 0e3bd4c3 (2026-12-01)
- ~~D26’s root bottom padding using only `systemBars()`, `displayCutout()`, and `ime()` (cee87ba)~~ → replaced by **D26** in 49c99c9f (2026-12-04)
- ~~Showing `TerminalLayout.statusCancel` in primary outline colors even while a backup is finalizing (7c8c57c9)~~ → replaced by **D78** in 0e8b2b24 (2026-12-09, implicit refinement)
- ~~Verbose graphical display setting labels (`Graphical display (Wayland)` and `Experimental; run Wayland apps in a graphical window`) in de5bb148~~ → replaced by **D82** in 15cc0def (2026-12-14, implicit refinement)
