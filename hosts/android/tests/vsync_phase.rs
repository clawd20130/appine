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
