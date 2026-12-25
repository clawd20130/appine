//! Pure VSync phase alignment, Choreographer keepalive, and ADPF work-duration pacing state machine.

pub const IDLE_VSYNC_KEEPALIVE: u8 = 3;
pub const INPUT_ACTIVE_WINDOW_NS: i64 = 300_000_000;
pub const LAUNCH_BOOST_DURATION_NS: i64 = 1_200_000_000;
pub const LAUNCH_SPIKE_COOLDOWN_NS: i64 = 500_000_000;
pub const MAX_REPORTED_WORK_NS: i64 = 50_000_000;
pub const MIN_REPORTED_WORK_NS: i64 = 1_000_000;

/// Bit layout shared with `DisplayPerfHintMath` in `DisplayPerfHint.kt`.
pub const TICK_FLAG_KEEP_ARMED: i64 = 1 << 0;
pub const TICK_FLAG_RESYNC_TIDS: i64 = 1 << 1;
pub const TICK_FLAG_WORKLOAD_SPIKE: i64 = 1 << 2;
pub const TICK_FLAG_IDLE_COOLDOWN: i64 = 1 << 3;
pub const TICK_WORK_DURATION_SHIFT: u32 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VsyncTickOutcome {
    pub keep_armed: bool,
    pub resync_tids: bool,
    pub workload_spike: bool,
    pub idle_cooldown: bool,
    pub reported_work_ns: i64,
}

impl VsyncTickOutcome {
    pub fn pack(self) -> i64 {
        let clamped = self.reported_work_ns.clamp(0, MAX_REPORTED_WORK_NS);
        let mut bits = clamped << TICK_WORK_DURATION_SHIFT;
        if self.keep_armed {
            bits |= TICK_FLAG_KEEP_ARMED;
        }
        if self.resync_tids {
            bits |= TICK_FLAG_RESYNC_TIDS;
        }
        if self.workload_spike {
            bits |= TICK_FLAG_WORKLOAD_SPIKE;
        }
        if self.idle_cooldown {
            bits |= TICK_FLAG_IDLE_COOLDOWN;
        }
        bits
    }

    #[allow(dead_code)]
    pub fn unpack(bits: i64) -> Self {
        Self {
            keep_armed: (bits & TICK_FLAG_KEEP_ARMED) != 0,
            resync_tids: (bits & TICK_FLAG_RESYNC_TIDS) != 0,
            workload_spike: (bits & TICK_FLAG_WORKLOAD_SPIKE) != 0,
            idle_cooldown: (bits & TICK_FLAG_IDLE_COOLDOWN) != 0,
            reported_work_ns: (bits >> TICK_WORK_DURATION_SHIFT).max(0),
        }
    }
}

#[derive(Debug, Default)]
pub struct VsyncPhaseTracker {
    seq: u64,
    last_ts_ns: i64,
    idle_ticks_remaining: u8,
}

impl VsyncPhaseTracker {
    #[allow(dead_code)]
    pub const fn new() -> Self {
        Self {
            seq: 0,
            last_ts_ns: 0,
            idle_ticks_remaining: 0,
        }
    }

    /// Clamps `candidate_ns` so alternating VSync and dirty-driven renders stay monotonic.
    pub fn next_presentation(&mut self, candidate_ns: i64) -> (i64, u64) {
        self.seq = self.seq.wrapping_add(1);
        let ts = if candidate_ns > 0 {
            let clamped = if self.last_ts_ns > 0 && candidate_ns <= self.last_ts_ns {
                self.last_ts_ns.saturating_add(1)
            } else {
                candidate_ns
            };
            self.last_ts_ns = clamped;
            clamped
        } else {
            0
        };
        (ts, self.seq)
    }

    pub fn should_keep_armed(&mut self, has_activity: bool) -> bool {
        if has_activity {
            self.idle_ticks_remaining = IDLE_VSYNC_KEEPALIVE;
            true
        } else if self.idle_ticks_remaining > 0 {
            self.idle_ticks_remaining -= 1;
            true
        } else {
            false
        }
    }

    pub fn reset_keepalive(&mut self) {
        self.idle_ticks_remaining = 0;
    }
}

pub fn target_period_ns(refresh_mhz: u32) -> i64 {
    if refresh_mhz == 0 {
        return 8_333_333;
    }
    let clamped = i64::from(refresh_mhz.clamp(1_000, 1_000_000));
    (1_000_000_000_000i64 / clamped).clamp(MIN_REPORTED_WORK_NS, MAX_REPORTED_WORK_NS)
}

#[derive(Debug, Default)]
pub struct VsyncPerfTracker {
    last_swap_ns: i64,
    last_input_ns: i64,
    last_spawn_gen: u64,
    last_topology_gen: u64,
    last_spike_ns: i64,
    launch_boost_until_ns: i64,
    in_idle: bool,
    missed_streak: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct VsyncPerfInput {
    pub frame_time_ns: i64,
    pub target_ns: i64,
    pub dirty: bool,
    pub has_wayland_work: bool,
    pub native_spawn_gen: u64,
    pub native_topology_gen: u64,
    pub last_swap_ns: i64,
    pub last_input_ns: i64,
}

impl VsyncPerfTracker {
    #[allow(dead_code)]
    pub const fn new() -> Self {
        Self {
            last_swap_ns: 0,
            last_input_ns: 0,
            last_spawn_gen: 0,
            last_topology_gen: 0,
            last_spike_ns: 0,
            launch_boost_until_ns: 0,
            in_idle: true,
            missed_streak: 0,
        }
    }

    pub fn reset(&mut self) {
        self.last_swap_ns = 0;
        self.last_input_ns = 0;
        self.last_spike_ns = 0;
        self.launch_boost_until_ns = 0;
        self.in_idle = true;
        self.missed_streak = 0;
    }

    pub fn on_vsync(
        &mut self,
        input: VsyncPerfInput,
        phase: &mut VsyncPhaseTracker,
    ) -> VsyncTickOutcome {
        let target = input
            .target_ns
            .clamp(MIN_REPORTED_WORK_NS, MAX_REPORTED_WORK_NS);
        let now = input.frame_time_ns;

        let mut resync_tids = false;
        let mut workload_spike = false;
        if input.native_topology_gen != self.last_topology_gen {
            self.last_topology_gen = input.native_topology_gen;
            resync_tids = true;
        }
        if input.native_spawn_gen != self.last_spawn_gen {
            let spawned = input.native_spawn_gen > self.last_spawn_gen && self.last_spawn_gen > 0;
            self.last_spawn_gen = input.native_spawn_gen;
            resync_tids = true;
            let cooldown_elapsed = self.last_spike_ns == 0
                || now.saturating_sub(self.last_spike_ns) >= LAUNCH_SPIKE_COOLDOWN_NS;
            if spawned && cooldown_elapsed {
                workload_spike = true;
                self.last_spike_ns = now;
                self.launch_boost_until_ns = now.saturating_add(LAUNCH_BOOST_DURATION_NS);
            }
        }

        if input.last_input_ns > self.last_input_ns {
            self.last_input_ns = input.last_input_ns;
        }
        let recent_input = self.last_input_ns > 0
            && now.saturating_sub(self.last_input_ns) <= INPUT_ACTIVE_WINDOW_NS;
        let in_launch = self.launch_boost_until_ns > 0 && now < self.launch_boost_until_ns;

        let swapped_since_last = input.last_swap_ns > self.last_swap_ns && input.last_swap_ns > 0;
        let swap_interval_ns = if swapped_since_last {
            let prev = self.last_swap_ns;
            self.last_swap_ns = input.last_swap_ns;
            if prev > 0 {
                input.last_swap_ns.saturating_sub(prev)
            } else {
                target
            }
        } else {
            0
        };

        let active = input.dirty || input.has_wayland_work || recent_input || in_launch;
        let keep_armed = phase.should_keep_armed(active);

        let reported_work_ns = if in_launch {
            self.missed_streak = 0;
            target
                .saturating_mul(2)
                .clamp(MIN_REPORTED_WORK_NS, MAX_REPORTED_WORK_NS)
        } else if input.dirty || swapped_since_last {
            let streak = self.missed_streak;
            self.missed_streak = 0;
            if swapped_since_last
                && swap_interval_ns > 0
                && swap_interval_ns <= MAX_REPORTED_WORK_NS * 2
            {
                // Floor at `target` so hitting 120 Hz holds ADPF uclamp steady instead of decaying.
                swap_interval_ns.clamp(target, MAX_REPORTED_WORK_NS)
            } else if streak > 0 {
                target
                    .saturating_mul(i64::from(streak.min(5)) + 1)
                    .clamp(target, MAX_REPORTED_WORK_NS)
            } else {
                target
            }
        } else if input.has_wayland_work {
            self.missed_streak = self.missed_streak.saturating_add(1).min(5);
            target
                .saturating_mul(i64::from(self.missed_streak) + 1)
                .clamp(target, MAX_REPORTED_WORK_NS)
        } else if recent_input {
            // Keep uclamp warm during gesture start without fabricating missed-frame spikes
            // when a tap or key press does not trigger a Wayland commit.
            self.missed_streak = 0;
            target
        } else {
            self.missed_streak = 0;
            0
        };

        let idle_cooldown = if !keep_armed && !self.in_idle {
            self.in_idle = true;
            self.missed_streak = 0;
            self.launch_boost_until_ns = 0;
            true
        } else {
            if reported_work_ns > 0 || workload_spike || active {
                self.in_idle = false;
            }
            false
        };

        VsyncTickOutcome {
            keep_armed,
            resync_tids,
            workload_spike,
            idle_cooldown,
            reported_work_ns,
        }
    }
}
