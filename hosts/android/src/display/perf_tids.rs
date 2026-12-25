//! CPU-activity-aware thread selection for Android ADPF `PerformanceHintManager.Session`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

pub const MAX_ADPF_TIDS: usize = 24;
pub const MAX_VENUS_TIDS: usize = 4;
pub const MAX_NATIVE_MAIN_TIDS: usize = 8;
pub const MAX_IN_PROC_WORKERS: usize = 6;
pub const MAX_NATIVE_CHILD_TIDS_PER_PROC: usize = 2;

/// Parses `utime + stime` from a Linux `/proc/.../stat` line, returning `None` for dead/zombie
/// tasks so exited threads never fail ADPF `setThreads` validation.
pub fn parse_proc_stat_ticks(stat_line: &str) -> Option<u64> {
    let close = stat_line.rfind(')')?;
    let rest = stat_line.get(close + 1..)?;
    let mut fields = rest.split_whitespace();
    let state = fields.next()?;
    if matches!(state, "Z" | "X" | "x") {
        return None;
    }
    let utime: u64 = fields.nth(10)?.parse().ok()?;
    let stime: u64 = fields.next()?.parse().ok()?;
    Some(utime.saturating_add(stime))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TidSample {
    pub tid: i32,
    pub ticks: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeProcSample {
    pub host_pid: i32,
    pub children: Vec<TidSample>,
}

/// Tracks previous per-TID CPU ticks so `select_perf_tids` ranks threads by recent delta.
#[derive(Debug, Default)]
pub struct CpuSampleTracker {
    prev_ticks: HashMap<i32, u64>,
}

impl CpuSampleTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Computes `(delta_ticks, is_unseen)` for `tid` and updates its baseline sample.
    pub fn observe(&mut self, tid: i32, ticks: u64) -> (u64, bool) {
        match self.prev_ticks.insert(tid, ticks) {
            Some(prev) => (ticks.saturating_sub(prev), false),
            None => (0, true),
        }
    }

    pub fn retain_live(&mut self, live: &HashSet<i32>) {
        self.prev_ticks.retain(|tid, _| live.contains(tid));
    }
}

pub struct PerfTidInputs<'a> {
    pub gles_tid: i32,
    pub wayland_tid: Option<i32>,
    pub native_procs: &'a [NativeProcSample],
    pub in_proc_workers: &'a [TidSample],
    pub venus_workers: &'a [TidSample],
}

fn rank_samples(
    samples: &[TidSample],
    tracker: &mut CpuSampleTracker,
    live: &mut HashSet<i32>,
) -> Vec<(i32, u64, bool, bool)> {
    let mut scored = Vec::with_capacity(samples.len());
    for s in samples {
        if s.tid <= 0 {
            continue;
        }
        live.insert(s.tid);
        let (delta, unseen) = tracker.observe(s.tid, s.ticks);
        scored.push((s.tid, delta, unseen, s.ticks > 0));
    }
    scored.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| b.2.cmp(&a.2))
            .then_with(|| b.3.cmp(&a.3))
            .then_with(|| b.0.cmp(&a.0))
    });
    scored
}

fn push_unique(out: &mut Vec<i32>, seen: &mut HashSet<i32>, tid: i32, cap: usize) {
    if tid > 0 && out.len() < cap && seen.insert(tid) {
        out.push(tid);
    }
}

/// Selects up to `max_tids` deduplicated Linux TIDs for ADPF registration.
pub fn select_perf_tids(
    inputs: &PerfTidInputs<'_>,
    tracker: &mut CpuSampleTracker,
    max_tids: usize,
) -> Vec<i32> {
    let cap = max_tids.max(1);
    let mut out = Vec::with_capacity(cap);
    let mut seen = HashSet::with_capacity(cap);
    let mut live = HashSet::new();

    push_unique(&mut out, &mut seen, inputs.gles_tid, cap);
    if let Some(wl) = inputs.wayland_tid {
        push_unique(&mut out, &mut seen, wl, cap);
    }

    // Reserve `:venus` and main native guest threads before child/RPC workers so bursty helper
    // processes cannot starve the GPU renderer or compositor.
    let ranked_venus = rank_samples(inputs.venus_workers, tracker, &mut live);
    for (tid, _, _, _) in ranked_venus.into_iter().take(MAX_VENUS_TIDS) {
        push_unique(&mut out, &mut seen, tid, cap);
    }

    for proc in inputs.native_procs.iter().take(MAX_NATIVE_MAIN_TIDS) {
        if proc.host_pid > 0 {
            live.insert(proc.host_pid);
            push_unique(&mut out, &mut seen, proc.host_pid, cap);
        }
    }

    let ranked_workers = rank_samples(inputs.in_proc_workers, tracker, &mut live);
    for (tid, _, _, _) in ranked_workers.into_iter().take(MAX_IN_PROC_WORKERS) {
        push_unique(&mut out, &mut seen, tid, cap);
    }

    for proc in inputs.native_procs {
        let ranked = rank_samples(&proc.children, tracker, &mut live);
        for (tid, delta, unseen, _) in ranked.into_iter().take(MAX_NATIVE_CHILD_TIDS_PER_PROC) {
            if delta > 0 || unseen {
                push_unique(&mut out, &mut seen, tid, cap);
            }
        }
    }

    tracker.retain_live(&live);
    out
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn read_tid_ticks(task_dir: &Path) -> Option<u64> {
    let stat = fs::read_to_string(task_dir.join("stat")).ok()?;
    parse_proc_stat_ticks(&stat)
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn scan_proc_child_tids(pid: i32, filter_venus: bool) -> Vec<TidSample> {
    let mut out = Vec::new();
    let dir = format!("/proc/{pid}/task");
    let Ok(entries) = fs::read_dir(&dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let Some(tid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
        else {
            continue;
        };
        if tid <= 0 || (!filter_venus && tid == pid) {
            continue;
        }
        let path = entry.path();
        if filter_venus {
            let Ok(comm) = fs::read_to_string(path.join("comm")) else {
                continue;
            };
            let name = comm.trim();
            if !name.starts_with("vkr-ring-") && name != "appine-venus" {
                continue;
            }
        }
        if let Some(ticks) = read_tid_ticks(&path) {
            out.push(TidSample { tid, ticks });
        }
    }
    out
}

pub fn collect_live_perf_tids(
    gles_tid: i32,
    wayland_tid: Option<i32>,
    native_host_pids: &[i32],
    worker_tids: &[i32],
    venus_pid: i32,
    tracker: &mut CpuSampleTracker,
) -> Vec<i32> {
    #[cfg(any(target_os = "android", target_os = "linux"))]
    {
        let native_procs: Vec<NativeProcSample> = native_host_pids
            .iter()
            .copied()
            .filter(|&pid| pid > 0 && read_tid_ticks(Path::new(&format!("/proc/{pid}"))).is_some())
            .map(|host_pid| NativeProcSample {
                host_pid,
                children: scan_proc_child_tids(host_pid, false),
            })
            .collect();

        let in_proc_workers: Vec<TidSample> = worker_tids
            .iter()
            .copied()
            .filter(|&tid| tid > 0)
            .filter_map(|tid| {
                let p = format!("/proc/self/task/{tid}");
                let ticks = read_tid_ticks(Path::new(&p))?;
                Some(TidSample { tid, ticks })
            })
            .collect();

        let venus_workers = if venus_pid > 0 {
            scan_proc_child_tids(venus_pid, true)
        } else {
            Vec::new()
        };

        let inputs = PerfTidInputs {
            gles_tid,
            wayland_tid,
            native_procs: &native_procs,
            in_proc_workers: &in_proc_workers,
            venus_workers: &venus_workers,
        };
        select_perf_tids(&inputs, tracker, MAX_ADPF_TIDS)
    }
    #[cfg(not(any(target_os = "android", target_os = "linux")))]
    {
        let _ = (native_host_pids, worker_tids, venus_pid, tracker);
        let mut out = Vec::new();
        if gles_tid > 0 {
            out.push(gles_tid);
        }
        if let Some(wl) = wayland_tid
            && wl > 0
            && !out.contains(&wl)
        {
            out.push(wl);
        }
        out
    }
}
