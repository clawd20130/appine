#[allow(dead_code)]
#[path = "../src/display/perf_tids.rs"]
mod perf_tids;

use perf_tids::{
    CpuSampleTracker, MAX_ADPF_TIDS, NativeProcSample, PerfTidInputs, TidSample,
    parse_proc_stat_ticks, select_perf_tids,
};

#[test]
fn parse_proc_stat_handles_spaces_parens_and_rejects_zombies() {
    let running = "29404 (Thread (11) rpc) S 2157 28797 28797 0 -1 4194304 10 0 0 0 120 35 0 0 20 0 12 0 12345 0 0";
    let zombie =
        "29405 (kalk) Z 2157 28797 28797 0 -1 4194304 10 0 0 0 120 35 0 0 20 0 12 0 12345 0 0";
    let dead =
        "29406 (kalk) X 2157 28797 28797 0 -1 4194304 10 0 0 0 120 35 0 0 20 0 12 0 12345 0 0";
    assert_eq!(parse_proc_stat_ticks(running), Some(155));
    assert_eq!(parse_proc_stat_ticks(zombie), None);
    assert_eq!(parse_proc_stat_ticks(dead), None);
    assert_eq!(parse_proc_stat_ticks("malformed"), None);
}

#[test]
fn select_perf_tids_prioritizes_active_native_venus_and_busy_workers_over_idle_pool() {
    let mut tracker = CpuSampleTracker::new();

    let idle_workers: Vec<TidSample> = (5001..=5012)
        .map(|tid| TidSample { tid, ticks: 500 })
        .collect();
    let mut workers_t0 = idle_workers.clone();
    workers_t0.push(TidSample {
        tid: 29404,
        ticks: 100,
    });
    workers_t0.push(TidSample {
        tid: 13343,
        ticks: 80,
    });

    let native_t0 = vec![
        NativeProcSample {
            host_pid: 29433,
            children: vec![
                TidSample {
                    tid: 29471,
                    ticks: 50,
                },
                TidSample {
                    tid: 29472,
                    ticks: 50,
                },
            ],
        },
        NativeProcSample {
            host_pid: 13346,
            children: vec![
                TidSample {
                    tid: 13355,
                    ticks: 40,
                },
                TidSample {
                    tid: 13399,
                    ticks: 40,
                },
            ],
        },
    ];
    let venus_t0 = vec![
        TidSample {
            tid: 29469,
            ticks: 200,
        },
        TidSample {
            tid: 13362,
            ticks: 150,
        },
        TidSample {
            tid: 29999,
            ticks: 999,
        },
    ];

    let _ = select_perf_tids(
        &PerfTidInputs {
            gles_tid: 26310,
            wayland_tid: Some(28846),
            native_procs: &native_t0,
            in_proc_workers: &workers_t0,
            venus_workers: &venus_t0,
        },
        &mut tracker,
        MAX_ADPF_TIDS,
    );

    let mut workers_t1 = idle_workers;
    workers_t1.push(TidSample {
        tid: 29404,
        ticks: 126,
    });
    workers_t1.push(TidSample {
        tid: 13343,
        ticks: 93,
    });
    // Newly seen idle worker with high historical ticks must not outrank active delta workers.
    workers_t1.push(TidSample {
        tid: 5999,
        ticks: 999_999,
    });

    let native_t1 = vec![
        NativeProcSample {
            host_pid: 29433,
            children: vec![
                TidSample {
                    tid: 29471,
                    ticks: 64,
                },
                TidSample {
                    tid: 29472,
                    ticks: 50,
                },
            ],
        },
        NativeProcSample {
            host_pid: 13346,
            children: vec![
                TidSample {
                    tid: 13355,
                    ticks: 51,
                },
                TidSample {
                    tid: 13399,
                    ticks: 40,
                },
            ],
        },
        NativeProcSample {
            host_pid: 31000,
            children: vec![],
        },
    ];
    let venus_t1 = vec![
        TidSample {
            tid: 29469,
            ticks: 218,
        },
        TidSample {
            tid: 13362,
            ticks: 159,
        },
        TidSample {
            tid: 29999,
            ticks: 999,
        },
    ];

    let selected = select_perf_tids(
        &PerfTidInputs {
            gles_tid: 26310,
            wayland_tid: Some(28846),
            native_procs: &native_t1,
            in_proc_workers: &workers_t1,
            venus_workers: &venus_t1,
        },
        &mut tracker,
        MAX_ADPF_TIDS,
    );

    assert!(selected.len() <= MAX_ADPF_TIDS);
    assert_eq!(selected[0], 26310);
    assert_eq!(selected[1], 28846);
    assert!(selected.contains(&29433));
    assert!(selected.contains(&13346));
    assert!(selected.contains(&31000));
    assert!(selected.contains(&29471));
    assert!(selected.contains(&13355));
    assert!(!selected.contains(&29472));
    assert!(!selected.contains(&13399));

    let pos_v1 = selected.iter().position(|&t| t == 29469).unwrap();
    let pos_v2 = selected.iter().position(|&t| t == 13362).unwrap();
    assert!(pos_v1 < pos_v2);

    let pos_w1 = selected.iter().position(|&t| t == 29404).unwrap();
    let pos_w2 = selected.iter().position(|&t| t == 13343).unwrap();
    let pos_unseen = selected.iter().position(|&t| t == 5999).unwrap();
    assert!(pos_w1 < pos_w2);
    assert!(pos_w2 < pos_unseen);
}

#[test]
fn select_perf_tids_reserves_venus_and_workers_under_many_native_procs() {
    let mut tracker = CpuSampleTracker::new();
    let many_procs: Vec<NativeProcSample> = (1000..1020)
        .map(|pid| NativeProcSample {
            host_pid: pid,
            children: vec![TidSample {
                tid: pid + 1000,
                ticks: 10,
            }],
        })
        .collect();
    let venus = vec![TidSample {
        tid: 9001,
        ticks: 10,
    }];
    let workers = vec![TidSample {
        tid: 8001,
        ticks: 10,
    }];

    let selected = select_perf_tids(
        &PerfTidInputs {
            gles_tid: 1,
            wayland_tid: Some(2),
            native_procs: &many_procs,
            in_proc_workers: &workers,
            venus_workers: &venus,
        },
        &mut tracker,
        MAX_ADPF_TIDS,
    );

    assert_eq!(selected.len(), MAX_ADPF_TIDS);
    assert!(selected.contains(&9001));
    assert!(selected.contains(&8001));
}
