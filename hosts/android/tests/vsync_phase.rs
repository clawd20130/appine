#[path = "../src/display/vsync_phase.rs"]
mod vsync_phase;

use vsync_phase::{IDLE_VSYNC_KEEPALIVE, VsyncPhaseTracker};

#[test]
fn vsync_phase_monotonic_timestamps_and_seq() {
    let mut tracker = VsyncPhaseTracker::default();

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
