//! CPU-activity-aware thread selection for Android ADPF `PerformanceHintManager.Session`.

use std::collections::{HashMap, HashSet};

pub const MAX_ADPF_TIDS: usize = 8;
pub const MAX_VENUS_TIDS: usize = 4;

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

/// Tracks previous per-TID CPU ticks so [`select_perf_tids`] ranks `:venus` worker threads by
/// recent CPU activity delta.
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

fn push_unique(out: &mut Vec<i32>, tid: i32, cap: usize) {
    if tid > 0 && out.len() < cap && !out.contains(&tid) {
        out.push(tid);
    }
}

/// Selects up to `max_tids` deduplicated Linux TIDs for ADPF registration: core compositor threads
/// (`appine-gles`, `appine-wayland`) first, followed by up to [`MAX_VENUS_TIDS`] `:venus` workers
/// ranked by recent CPU tick delta.
///
/// The selected `:venus` tail is sorted by TID so equal active sets keep a stable order and avoid
/// redundant `Session.setThreads` Binder calls when two rings swap CPU rank.
pub fn select_perf_tids(
    gles_tid: i32,
    wayland_tid: Option<i32>,
    venus_workers: &[TidSample],
    tracker: &mut CpuSampleTracker,
    max_tids: usize,
) -> Vec<i32> {
    let cap = max_tids.max(1);
    let mut out = Vec::with_capacity(cap);
    let mut live = HashSet::with_capacity(venus_workers.len());

    push_unique(&mut out, gles_tid, cap);
    if let Some(wl) = wayland_tid {
        push_unique(&mut out, wl, cap);
    }
    let core_len = out.len();

    let mut scored = Vec::with_capacity(venus_workers.len());
    for s in venus_workers {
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

    let venus_cap = cap.min(core_len + MAX_VENUS_TIDS);
    for (tid, _, _, _) in scored {
        if out.len() >= venus_cap {
            break;
        }
        push_unique(&mut out, tid, venus_cap);
    }
    out[core_len..].sort_unstable();

    tracker.retain_live(&live);
    out
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn scan_venus_worker_tids(venus_pid: i32) -> Vec<TidSample> {
    use std::fs;

    let mut out = Vec::new();
    let dir = format!("/proc/{venus_pid}/task");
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
        if tid <= 0 {
            continue;
        }
        let path = entry.path();
        let Ok(comm) = fs::read_to_string(path.join("comm")) else {
            continue;
        };
        let name = comm.trim();
        if !name.starts_with("vkr-ring-") && name != "appine-venus" {
            continue;
        }
        let Ok(stat) = fs::read_to_string(path.join("stat")) else {
            continue;
        };
        if let Some(ticks) = parse_proc_stat_ticks(&stat) {
            out.push(TidSample { tid, ticks });
        }
    }
    out
}

/// Collects live compositor and `:venus` worker TIDs for Android ADPF registration.
///
/// When `venus_pid <= 0`, skips `/proc` scanning completely and returns only the in-process
/// compositor threads.
pub fn collect_live_perf_tids(
    gles_tid: i32,
    wayland_tid: Option<i32>,
    venus_pid: i32,
    tracker: &mut CpuSampleTracker,
) -> Vec<i32> {
    #[cfg(any(target_os = "android", target_os = "linux"))]
    let venus_workers = if venus_pid > 0 {
        scan_venus_worker_tids(venus_pid)
    } else {
        Vec::new()
    };
    #[cfg(not(any(target_os = "android", target_os = "linux")))]
    let venus_workers = {
        let _ = venus_pid;
        Vec::new()
    };
    select_perf_tids(
        gles_tid,
        wayland_tid,
        &venus_workers,
        tracker,
        MAX_ADPF_TIDS,
    )
}
