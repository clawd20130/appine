#[allow(dead_code)]
#[path = "../src/display/vsync_phase.rs"]
mod vsync_phase;

use vsync_phase::{
    DEFAULT_TARGET_NS, IDLE_VSYNC_KEEPALIVE, MAX_REPORTED_WORK_NS, MAX_VALID_WORK_NS,
    VsyncPerfInput, VsyncPerfTracker, VsyncPhaseTracker, VsyncTickOutcome, target_period_ns,
};

#[test]
fn vsync_phase_monotonic_timestamps_and_seq() {
    let mut tracker = VsyncPhaseTracker::default();

    // Non-positive timestamp before any valid clock sample stays 0.
    let (ns0, seq0) = tracker.next_presentation(0);
    assert_eq!(ns0, 0);
    assert_eq!(seq0, 1);

    tracker.record_vsync();
    let (ns1, seq1) = tracker.next_presentation(1_000_000_000);
    assert_eq!(ns1, 1_000_000_000);
    assert_eq!(seq1, 2);

    // Three idle hardware VSync ticks advance the refresh counter before the next presentation.
    tracker.record_vsync();
    tracker.record_vsync();
    tracker.record_vsync();
    let (ns2, seq2) = tracker.next_presentation(1_025_000_000);
    assert_eq!(ns2, 1_025_000_000);
    assert_eq!(seq2, 5);

    // Backwards, equal, and non-positive candidates after a valid sample are clamped strictly
    // forward, and non-VSync presentations between ticks still advance seq monotonically.
    let (ns3, seq3) = tracker.next_presentation(1_024_000_000);
    assert_eq!(ns3, 1_025_000_001);
    assert_eq!(seq3, 6);

    let (ns4, seq4) = tracker.next_presentation(1_025_000_001);
    assert_eq!(ns4, 1_025_000_002);
    assert_eq!(seq4, 7);

    tracker.record_vsync();
    let (ns5, seq5) = tracker.next_presentation(0);
    assert_eq!(ns5, 1_025_000_003);
    assert_eq!(seq5, 8);

    let (ns6, seq6) = tracker.next_presentation(-500);
    assert_eq!(ns6, 1_025_000_004);
    assert_eq!(seq6, 9);
}

#[test]
fn vsync_keepalive_stays_armed_while_active_and_disarms_after_idle_ticks() {
    let mut tracker = VsyncPhaseTracker::default();

    assert!(tracker.should_keep_armed(true));
    assert!(tracker.should_keep_armed(true));

    // Activity mid-countdown restores the full idle keepalive budget.
    assert!(tracker.should_keep_armed(false));
    assert!(tracker.should_keep_armed(true));

    for _ in 0..IDLE_VSYNC_KEEPALIVE {
        assert!(tracker.should_keep_armed(false));
    }
    assert!(!tracker.should_keep_armed(false));
    assert!(!tracker.should_keep_armed(false));

    assert!(tracker.should_keep_armed(true));
    tracker.reset_keepalive();
    assert!(!tracker.should_keep_armed(false));
}

#[test]
fn vsync_perf_preserves_measured_work_escalates_real_misses_and_cools_cleanly() {
    assert_eq!(target_period_ns(0), DEFAULT_TARGET_NS);
    let target = target_period_ns(120_000);
    assert_eq!(target, 8_333_333);

    // Default::default() must match new() (starting idle so cold idle ticks never emit spurious cooldown).
    let mut phase = VsyncPhaseTracker::default();
    let mut perf = VsyncPerfTracker::default();
    let t0 = 10_000_000_000i64;

    let cold = perf.on_vsync(
        VsyncPerfInput {
            frame_time_ns: t0,
            target_ns: target,
            dirty: false,
            had_activity: false,
            needs_present: false,
            imports_retrying: false,
            has_wayland_work: false,
            actual_work_ns: 0,
            last_input_ns: 0,
        },
        &mut phase,
    );
    assert!(!cold.keep_armed);
    assert!(!cold.idle_cooldown);
    assert_eq!(cold.reported_work_ns, 0);

    // Light on-time 120 Hz frame (1.2 ms) preserves its actual duration instead of inflating to target.
    let r_light = perf.on_vsync(
        VsyncPerfInput {
            frame_time_ns: t0 + target,
            target_ns: target,
            dirty: true,
            had_activity: true,
            needs_present: false,
            imports_retrying: false,
            has_wayland_work: true,
            actual_work_ns: 1_200_000,
            last_input_ns: t0,
        },
        &mut phase,
    );
    assert!(r_light.keep_armed);
    assert!(!r_light.idle_cooldown);
    assert_eq!(r_light.reported_work_ns, 1_200_000);
    assert_eq!(VsyncTickOutcome::unpack(r_light.pack()), r_light);

    // Eager pre-VSync upload (`needs_present = true`, `dirty = false`) must NOT trigger a missed-frame spike.
    let r_eager = perf.on_vsync(
        VsyncPerfInput {
            frame_time_ns: t0 + target * 2,
            target_ns: target,
            dirty: false,
            had_activity: false,
            needs_present: true,
            imports_retrying: false,
            has_wayland_work: true,
            actual_work_ns: 900_000,
            last_input_ns: t0,
        },
        &mut phase,
    );
    assert!(r_eager.keep_armed);
    assert_eq!(r_eager.reported_work_ns, 900_000);

    // Pending dma-buf GPU fence (`imports_retrying = true`) escalates missed streak above target.
    let r_fence1 = perf.on_vsync(
        VsyncPerfInput {
            frame_time_ns: t0 + target * 3,
            target_ns: target,
            dirty: false,
            had_activity: false,
            needs_present: false,
            imports_retrying: true,
            has_wayland_work: true,
            actual_work_ns: 200_000,
            last_input_ns: t0,
        },
        &mut phase,
    );
    assert!(r_fence1.keep_armed);
    assert_eq!(r_fence1.reported_work_ns, target * 2);

    // Consecutive Wayland-work miss continues escalating.
    let r_miss2 = perf.on_vsync(
        VsyncPerfInput {
            frame_time_ns: t0 + target * 4,
            target_ns: target,
            dirty: false,
            had_activity: false,
            needs_present: false,
            imports_retrying: false,
            has_wayland_work: true,
            actual_work_ns: 0,
            last_input_ns: t0,
        },
        &mut phase,
    );
    assert!(r_miss2.keep_armed);
    assert_eq!(r_miss2.reported_work_ns, target * 3);

    // Outlier work sample (> MAX_VALID_WORK_NS) is filtered out; valid heavy frame clamps to MAX_REPORTED_WORK_NS.
    let r_outlier = perf.on_vsync(
        VsyncPerfInput {
            frame_time_ns: t0 + target * 5,
            target_ns: target,
            dirty: true,
            had_activity: true,
            needs_present: false,
            imports_retrying: false,
            has_wayland_work: false,
            actual_work_ns: MAX_VALID_WORK_NS + 1,
            last_input_ns: 0,
        },
        &mut phase,
    );
    assert_eq!(r_outlier.reported_work_ns, 0);

    let r_heavy = perf.on_vsync(
        VsyncPerfInput {
            frame_time_ns: t0 + target * 6,
            target_ns: target,
            dirty: true,
            had_activity: true,
            needs_present: false,
            imports_retrying: false,
            has_wayland_work: false,
            actual_work_ns: MAX_VALID_WORK_NS,
            last_input_ns: 0,
        },
        &mut phase,
    );
    assert_eq!(r_heavy.reported_work_ns, MAX_REPORTED_WORK_NS);

    // Going idle after input window expires drains keepalive ticks and emits idle_cooldown once.
    let t_idle = t0 + 1_000_000_000;
    let mut cooldowns = 0;
    for step in 0..=(IDLE_VSYNC_KEEPALIVE as i64 + 2) {
        let r = perf.on_vsync(
            VsyncPerfInput {
                frame_time_ns: t_idle + step * target,
                target_ns: target,
                dirty: false,
                had_activity: false,
                needs_present: false,
                imports_retrying: false,
                has_wayland_work: false,
                actual_work_ns: 0,
                last_input_ns: t0,
            },
            &mut phase,
        );
        if r.idle_cooldown {
            assert!(!r.keep_armed);
            assert_eq!(r.reported_work_ns, 0);
            cooldowns += 1;
        }
    }
    assert_eq!(cooldowns, 1, "must emit idle_cooldown exactly once");
}

#[test]
fn vsync_perf_recent_input_keeps_armed_without_fabricating_work() {
    let target = target_period_ns(120_000);
    let mut phase = VsyncPhaseTracker::default();
    let mut perf = VsyncPerfTracker::new();
    let t0 = 5_000_000_000i64;

    for step in 0..10i64 {
        let r = perf.on_vsync(
            VsyncPerfInput {
                frame_time_ns: t0 + step * target,
                target_ns: target,
                dirty: false,
                had_activity: false,
                needs_present: false,
                imports_retrying: false,
                has_wayland_work: false,
                actual_work_ns: 0,
                last_input_ns: t0,
            },
            &mut phase,
        );
        assert!(r.keep_armed);
        assert!(!r.idle_cooldown);
        assert_eq!(r.reported_work_ns, 0);
    }
}
