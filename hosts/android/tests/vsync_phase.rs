#[path = "../src/display/vsync_phase.rs"]
mod vsync_phase;

use vsync_phase::{IDLE_VSYNC_KEEPALIVE, VsyncPhaseTracker};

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

    // Backwards candidate timestamp is clamped strictly forward, and a non-VSync presentation
    // between ticks still advances seq without falling behind subsequent VSync ticks.
    let (ns3, seq3) = tracker.next_presentation(1_024_000_000);
    assert_eq!(ns3, 1_025_000_001);
    assert_eq!(seq3, 6);

    // A non-positive candidate after a valid timestamp must never regress to 0.
    tracker.record_vsync();
    let (ns4, seq4) = tracker.next_presentation(0);
    assert_eq!(ns4, 1_025_000_002);
    assert_eq!(seq4, 7);
}

#[test]
fn vsync_keepalive_stays_armed_while_active_and_disarms_after_idle_ticks() {
    let mut tracker = VsyncPhaseTracker::default();

    assert!(tracker.should_keep_armed(true));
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
