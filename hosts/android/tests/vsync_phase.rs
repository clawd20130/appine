#[allow(dead_code)]
#[path = "../src/display/vsync_phase.rs"]
mod vsync_phase;

use vsync_phase::{
    IDLE_VSYNC_KEEPALIVE, LAUNCH_BOOST_DURATION_NS, LAUNCH_SPIKE_COOLDOWN_NS, VsyncPerfInput,
    VsyncPerfTracker, VsyncPhaseTracker, VsyncTickOutcome, target_period_ns,
};

#[test]
fn vsync_phase_monotonic_timestamps_and_seq() {
    let mut tracker = VsyncPhaseTracker::new();

    let (ns1, seq1) = tracker.next_presentation(1_000_000_000);
    assert_eq!(ns1, 1_000_000_000);
    assert_eq!(seq1, 1);

    let (ns2, seq2) = tracker.next_presentation(1_008_333_333);
    assert_eq!(ns2, 1_008_333_333);
    assert_eq!(seq2, 2);

    let (ns3, seq3) = tracker.next_presentation(1_008_000_000);
    assert_eq!(ns3, 1_008_333_334);
    assert_eq!(seq3, 3);

    let (ns4, seq4) = tracker.next_presentation(0);
    assert_eq!(ns4, 0);
    assert_eq!(seq4, 4);
}

#[test]
fn vsync_keepalive_stays_armed_while_active_and_disarms_after_idle_ticks() {
    let mut tracker = VsyncPhaseTracker::new();

    assert!(tracker.should_keep_armed(true));
    assert!(tracker.should_keep_armed(true));

    for _ in 0..IDLE_VSYNC_KEEPALIVE {
        assert!(tracker.should_keep_armed(false));
    }
    assert!(!tracker.should_keep_armed(false));
    assert!(!tracker.should_keep_armed(false));

    assert!(tracker.should_keep_armed(true));
}

#[test]
fn vsync_perf_reports_missed_frames_launch_spikes_and_idle_cooldown() {
    let target = target_period_ns(120_000);
    assert_eq!(target, 8_333_333);

    let mut phase = VsyncPhaseTracker::new();
    let mut perf = VsyncPerfTracker::new();
    let t0 = 10_000_000_000i64;

    let r0 = perf.on_vsync(
        VsyncPerfInput {
            frame_time_ns: t0,
            target_ns: target,
            dirty: true,
            has_wayland_work: true,
            native_spawn_gen: 1,
            native_topology_gen: 1,
            last_swap_ns: t0,
            last_input_ns: t0,
        },
        &mut phase,
    );
    assert!(r0.keep_armed);
    assert!(r0.resync_tids);
    assert!(!r0.workload_spike);
    assert!(!r0.idle_cooldown);
    assert_eq!(r0.reported_work_ns, target);
    assert_eq!(VsyncTickOutcome::unpack(r0.pack()), r0);

    let r1 = perf.on_vsync(
        VsyncPerfInput {
            frame_time_ns: t0 + target,
            target_ns: target,
            dirty: false,
            has_wayland_work: true,
            native_spawn_gen: 1,
            native_topology_gen: 1,
            last_swap_ns: t0,
            last_input_ns: t0,
        },
        &mut phase,
    );
    assert!(r1.keep_armed);
    assert_eq!(r1.reported_work_ns, target * 2);

    let t_launch = t0 + target * 2;
    let r2 = perf.on_vsync(
        VsyncPerfInput {
            frame_time_ns: t_launch,
            target_ns: target,
            dirty: false,
            has_wayland_work: false,
            native_spawn_gen: 2,
            native_topology_gen: 2,
            last_swap_ns: t0,
            last_input_ns: t0,
        },
        &mut phase,
    );
    assert!(r2.keep_armed);
    assert!(r2.resync_tids);
    assert!(r2.workload_spike);
    assert_eq!(r2.reported_work_ns, target * 2);

    // Rapid second spawn inside cooldown still resyncs TIDs but throttles workload_spike.
    let r_rapid = perf.on_vsync(
        VsyncPerfInput {
            frame_time_ns: t_launch + LAUNCH_SPIKE_COOLDOWN_NS / 2,
            target_ns: target,
            dirty: false,
            has_wayland_work: false,
            native_spawn_gen: 3,
            native_topology_gen: 3,
            last_swap_ns: t0,
            last_input_ns: t0,
        },
        &mut phase,
    );
    assert!(r_rapid.resync_tids);
    assert!(!r_rapid.workload_spike);

    // Native guest exit triggers resync_tids without workload_spike.
    let t_exit = t_launch + LAUNCH_BOOST_DURATION_NS + 50_000_000;
    let r_exit = perf.on_vsync(
        VsyncPerfInput {
            frame_time_ns: t_exit,
            target_ns: target,
            dirty: false,
            has_wayland_work: false,
            native_spawn_gen: 3,
            native_topology_gen: 4,
            last_swap_ns: t0,
            last_input_ns: t0,
        },
        &mut phase,
    );
    assert!(r_exit.resync_tids);
    assert!(!r_exit.workload_spike);

    let mut saw_cooldown = false;
    let t_idle = t_exit + 50_000_000;
    for step in 0..=(IDLE_VSYNC_KEEPALIVE as i64 + 1) {
        let r = perf.on_vsync(
            VsyncPerfInput {
                frame_time_ns: t_idle + step * target,
                target_ns: target,
                dirty: false,
                has_wayland_work: false,
                native_spawn_gen: 3,
                native_topology_gen: 4,
                last_swap_ns: t0,
                last_input_ns: t0,
            },
            &mut phase,
        );
        if r.idle_cooldown {
            assert!(!r.keep_armed);
            assert_eq!(r.reported_work_ns, 0);
            saw_cooldown = true;
            break;
        }
    }
    assert!(saw_cooldown, "must emit idle_cooldown once desktop is idle");
}

#[test]
fn vsync_perf_recent_input_without_wayland_work_does_not_ramp_missed_streak() {
    let target = target_period_ns(120_000);
    let mut phase = VsyncPhaseTracker::new();
    let mut perf = VsyncPerfTracker::new();
    let t0 = 5_000_000_000i64;

    for step in 0..10i64 {
        let r = perf.on_vsync(
            VsyncPerfInput {
                frame_time_ns: t0 + step * target,
                target_ns: target,
                dirty: false,
                has_wayland_work: false,
                native_spawn_gen: 1,
                native_topology_gen: 1,
                last_swap_ns: 0,
                last_input_ns: t0,
            },
            &mut phase,
        );
        assert!(r.keep_armed);
        assert_eq!(r.reported_work_ns, target);
    }
}
