# Notifications, fault reports and diagnostics (android/reports) Decisions

> Snapshot of current consensus. Evolution: `git log --grep="MODULE: android/reports"`
>
> Last distilled: 2026-12-24 (HEAD = d6abf024)
>
> Decisions on android/reports made before it was split from android/service keep their `android/service` tags and live in `.agents/decisions/android/service.md`: D6, D24, D29, and the notification, report and diagnostic parts of D10, D14, D15, D18, D19, D21, D23, D28 and D32.

## Active

### D1: Non-ongoing notifications, fault reports and diagnostics have a dedicated module

- **What**: android/reports owns `Notifications.kt` and `Diagnostics.kt` (`Notifications`, `ReportReceiver`, `Diagnostics`, `DiagnosticFiles` and `DiagnosticProvider`), while ongoing notification id 1 and event-routing decisions stay in `android/service`.
- **Why**: Non-ongoing notifications, copyable fault reports and service-independent diagnostic retention/export needed a focused module map.
- **Tradeoffs**: Pre-split decisions remain in `.agents/decisions/android/service.md`, and notification-routing decisions remain in `android/service`.
- **Watch out**: Adding notification channels, notification IDs or privacy redaction rules requires checking both `android/service` and `android/reports`.
- **Source**: e4d7bbe5

### D2: Listen notifications identify both ports

- **What**: Include guest and host ports in the notification tag and retain the guest port in the numeric ID.
- **Why**: Remapping the host port must distinguish successive notifications.
- **Tradeoffs**: Both endpoints must be available at cancellation.
- **Watch out**: Validate the full port range before forming a key.
- **Source**: ae1e05e0

### D3: New network channels request heads-up listen alerts

- **What**: Create the network notification channel with its existing ID and `IMPORTANCE_HIGH`.
- **Why**: Users want a visible alert when a guest service starts listening.
- **Tradeoffs**: Android preserves an existing channel’s importance, so users upgrading may need to raise it themselves.
- **Watch out**: Channel settings and Do Not Disturb can still suppress the banner.
- **Source**: 58c1ea37

### D4: Listen notifications display and copy the same endpoint

- **What**: Use the concrete bind IP or a compatible Wi-Fi or Ethernet address from the shared LAN helpers, pair it with the host port, bracket IPv6, and key the copy action by notification tag.
- **Why**: Copying the displayed endpoint should use the same address selection rules as the port mappings dialog while respecting the socket’s bind.
- **Tradeoffs**: Both callers share the address preference order, and the notification shows just the host port when no address qualifies.
- **Watch out**: A wildcard listener needs an address matching its interface and family, and even a matching address can go stale after a network change.
- **Source**: 118e3d96, 09abc97f

### D5: Fault reports and diagnostics record Wayland GUI mode from saved settings

- **What**: `Diagnostics.environment` appends `, Wayland GUI` when `Settings.gui(context)` is enabled, keeping diagnostic assembly independent of native kernel calls.
- **Why**: Fault reports and exported diagnostic archives need to indicate whether Wayland GUI mode was active for troubleshooting.
- **Tradeoffs**: Reports reflect the persisted GUI preference rather than querying a live native handle, matching `Settings.gpu`.
- **Watch out**: Keep the formatting aligned with the existing `Vulkan GPU` environment token.
- **Source**: de5bb148

### D6: Fault reports and diagnostics append `(dma-buf)` to `Vulkan GPU` when both settings are enabled

- **What**: Format `, Vulkan GPU (dma-buf)` in `Diagnostics.environment` when both `Settings.gpu` and `Settings.gpuDmabuf` are enabled, preserving `, Vulkan GPU` substring compatibility.
- **Why**: Diagnostic reports need to distinguish GPU dma-buf runs from plain Vulkan GPU runs without breaking existing `, Vulkan GPU` assertions.
- **Tradeoffs**: Reports record only the persisted preference state rather than whether the host Vulkan driver qualified for dma-buf emulation (which remains in logcat).
- **Watch out**: Keep the token formatting aligned with `, Vulkan GPU` and `, Wayland GUI` so downstream checks and parsers stay compatible.
- **Source**: 9a7d20f6
