#[allow(dead_code)]
#[path = "../src/display/perf_tids.rs"]
mod perf_tids;

use perf_tids::{
    CpuSampleTracker, MAX_ADPF_TIDS, MAX_VENUS_TIDS, TidSample, parse_proc_stat_ticks,
    select_perf_tids,
};

#[test]
fn parse_proc_stat_handles_spaces_parens_and_rejects_zombies() {
    let running = "29404 (vkr-ring (1)) S 2157 28797 28797 0 -1 4194304 10 0 0 0 120 35 0 0 20 0 12 0 12345 0 0";
    let zombie = "29405 (vkr-ring-0) Z 2157 28797 28797 0 -1 4194304 10 0 0 0 120 35 0 0 20 0 12 0 12345 0 0";
    let dead = "29406 (vkr-ring-1) X 2157 28797 28797 0 -1 4194304 10 0 0 0 120 35 0 0 20 0 12 0 12345 0 0";
    let dead_lower = "29407 (vkr-ring-2) x 2157 28797 28797 0 -1 4194304 10 0 0 0 120 35 0 0 20 0 12 0 12345 0 0";
    assert_eq!(parse_proc_stat_ticks(running), Some(155));
    assert_eq!(parse_proc_stat_ticks(zombie), None);
    assert_eq!(parse_proc_stat_ticks(dead), None);
    assert_eq!(parse_proc_stat_ticks(dead_lower), None);
    assert_eq!(parse_proc_stat_ticks("malformed"), None);
}

#[test]
fn select_perf_tids_ranks_active_venus_rings_and_keeps_stable_order() {
    let mut tracker = CpuSampleTracker::new();

    // Baseline sample: 6 venus threads (exceeds MAX_VENUS_TIDS = 4).
    let venus_t0 = vec![
        TidSample {
            tid: 2001,
            ticks: 100,
        },
        TidSample {
            tid: 2002,
            ticks: 100,
        },
        TidSample {
            tid: 2003,
            ticks: 500,
        },
        TidSample {
            tid: 2004,
            ticks: 500,
        },
        TidSample {
            tid: 2005,
            ticks: 500,
        },
        TidSample {
            tid: 2006,
            ticks: 500,
        },
    ];
    let _ = select_perf_tids(101, Some(102), &venus_t0, &mut tracker, MAX_ADPF_TIDS);

    // Sample 1: 2001 (+30) and 2002 (+10) are active, 2006 (+5), 2003 (+1); 2004/2005 idle.
    let venus_t1 = vec![
        TidSample {
            tid: 2001,
            ticks: 130,
        },
        TidSample {
            tid: 2002,
            ticks: 110,
        },
        TidSample {
            tid: 2003,
            ticks: 501,
        },
        TidSample {
            tid: 2004,
            ticks: 500,
        },
        TidSample {
            tid: 2005,
            ticks: 500,
        },
        TidSample {
            tid: 2006,
            ticks: 505,
        },
    ];
    let s1 = select_perf_tids(101, Some(102), &venus_t1, &mut tracker, MAX_ADPF_TIDS);
    assert_eq!(s1.len(), 2 + MAX_VENUS_TIDS);
    // Core threads stay first; selected venus threads are sorted ascending for setThreads stability.
    assert_eq!(s1, vec![101, 102, 2001, 2002, 2003, 2006]);

    // Sample 2: 2006 and 2002 swap CPU rank with 2001 and 2003, yet the active set is unchanged ->
    // output order must remain identical so `setThreads` is not called redundantly.
    let venus_t2 = vec![
        TidSample {
            tid: 2001,
            ticks: 132,
        },
        TidSample {
            tid: 2002,
            ticks: 150,
        },
        TidSample {
            tid: 2003,
            ticks: 520,
        },
        TidSample {
            tid: 2004,
            ticks: 500,
        },
        TidSample {
            tid: 2005,
            ticks: 500,
        },
        TidSample {
            tid: 2006,
            ticks: 560,
        },
    ];
    let s2 = select_perf_tids(101, Some(102), &venus_t2, &mut tracker, MAX_ADPF_TIDS);
    assert_eq!(s2, s1);
}

#[test]
fn select_perf_tids_deduplicates_and_respects_cap() {
    let mut tracker = CpuSampleTracker::new();
    let venus = vec![
        TidSample { tid: 0, ticks: 10 },
        TidSample { tid: -5, ticks: 10 },
        TidSample {
            tid: 101,
            ticks: 99,
        },
        TidSample {
            tid: 3001,
            ticks: 50,
        },
        TidSample {
            tid: 3002,
            ticks: 40,
        },
    ];
    let selected = select_perf_tids(101, Some(101), &venus, &mut tracker, 2);
    assert_eq!(selected.len(), 2);
    assert_eq!(selected[0], 101);
    assert!(selected[1] == 3001 || selected[1] == 3002);
}
