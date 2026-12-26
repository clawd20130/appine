//! Pure VSync phase alignment, Choreographer keepalive, and ADPF work-duration pacing state machine.

/// Consecutive idle VSync ticks to stay armed after the last active frame or callback.
pub const IDLE_VSYNC_KEEPALIVE: u8 = 3;
/// Window after recent pointer/touch/key input to keep Choreographer armed for immediate response.
pub const INPUT_ACTIVE_WINDOW_NS: i64 = 300_000_000;
/// Conservative 60 Hz fallback target period when the active display refresh rate is unknown.
pub const DEFAULT_TARGET_NS: i64 = 16_666_666;
pub const MIN_TARGET_NS: i64 = 1_000_000;
pub const MAX_TARGET_NS: i64 = 50_000_000;
pub const MAX_REPORTED_WORK_NS: i64 = 100_000_000;
pub const MAX_VALID_WORK_NS: i64 = 500_000_000;
pub const MAX_MISSED_STREAK: u32 = 5;

/// Packed bitfield layout shared with `DisplayPerfHintMath` in `DisplayPerfHint.kt`.
pub const TICK_FLAG_KEEP_ARMED: i64 = 1 << 0;
pub const TICK_FLAG_IDLE_COOLDOWN: i64 = 1 << 1;
pub const TICK_WORK_DURATION_SHIFT: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VsyncTickOutcome {
    pub keep_armed: bool,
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
        if self.idle_cooldown {
            bits |= TICK_FLAG_IDLE_COOLDOWN;
        }
        bits
    }

    #[allow(dead_code)]
    pub fn unpack(bits: i64) -> Self {
        Self {
            keep_armed: (bits & TICK_FLAG_KEEP_ARMED) != 0,
            idle_cooldown: (bits & TICK_FLAG_IDLE_COOLDOWN) != 0,
            reported_work_ns: (bits >> TICK_WORK_DURATION_SHIFT).max(0),
        }
    }
}

pub fn target_period_ns(refresh_mhz: u32) -> i64 {
    if refresh_mhz == 0 {
        return DEFAULT_TARGET_NS;
    }
    let clamped = i64::from(refresh_mhz.clamp(1_000, 1_000_000));
    (1_000_000_000_000i64 / clamped).clamp(MIN_TARGET_NS, MAX_TARGET_NS)
}

#[derive(Debug, Default)]
pub struct VsyncPhaseTracker {
    vsync_seq: u64,
    presented_seq: u64,
    last_ts_ns: i64,
    idle_ticks_remaining: u8,
}

impl VsyncPhaseTracker {
    /// Advances the monotonic hardware VSync counter on each Choreographer tick.
    pub fn record_vsync(&mut self) {
        self.vsync_seq = self.vsync_seq.wrapping_add(1);
    }

    /// Computes a strictly monotonic `CLOCK_MONOTONIC` presentation timestamp (in nanoseconds) and
    /// monotonic sequence counter for `wp_presentation_feedback`.
    ///
    /// Reports Choreographer's actual hardware VSync `frame_time_ns` (`<= now`), clamped so
    /// alternating VSync-driven and non-VSync renders never move backwards in time. The sequence
    /// counter tracks [`Self::record_vsync`] across idle ticks while still advancing strictly
    /// monotonically if a non-VSync presentation occurs between ticks.
    pub fn next_presentation(&mut self, candidate_ns: i64) -> (i64, u64) {
        let next_seq = self.presented_seq.wrapping_add(1);
        let seq = if self.vsync_seq.wrapping_sub(next_seq) < (1u64 << 63) {
            self.vsync_seq
        } else {
            self.vsync_seq = next_seq;
            next_seq
        };
        self.presented_seq = seq;

        let ts = if candidate_ns > 0 && candidate_ns > self.last_ts_ns {
            candidate_ns
        } else if self.last_ts_ns > 0 {
            self.last_ts_ns.saturating_add(1)
        } else {
            0
        };
        self.last_ts_ns = ts;
        (ts, seq)
    }

    /// Updates the idle keepalive budget and returns whether the VSync source should stay armed.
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

#[derive(Debug, Clone, Copy)]
pub struct VsyncPerfInput {
    pub frame_time_ns: i64,
    pub target_ns: i64,
    pub dirty: bool,
    pub had_activity: bool,
    pub needs_present: bool,
    pub imports_retrying: bool,
    pub has_wayland_work: bool,
    pub actual_work_ns: i64,
    pub last_input_ns: i64,
}

#[derive(Debug)]
pub struct VsyncPerfTracker {
    last_input_ns: i64,
    in_idle: bool,
    missed_streak: u32,
}

impl Default for VsyncPerfTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl VsyncPerfTracker {
    pub const fn new() -> Self {
        Self {
            last_input_ns: 0,
            in_idle: true,
            missed_streak: 0,
        }
    }

    pub fn reset(&mut self) {
        self.last_input_ns = 0;
        self.in_idle = true;
        self.missed_streak = 0;
    }

    fn next_missed_overrun(&mut self, target: i64) -> i64 {
        self.missed_streak = self.missed_streak.saturating_add(1).min(MAX_MISSED_STREAK);
        target
            .saturating_mul(i64::from(self.missed_streak) + 1)
            .clamp(target, MAX_REPORTED_WORK_NS)
    }

    /// Evaluates one Choreographer VSync tick, combining real measured render-thread work duration
    /// with true missed-VSync detection (pending dma-buf GPU fences or stalled Wayland frame work)
    /// and clean idle-cooldown transitions.
    pub fn on_vsync(
        &mut self,
        input: VsyncPerfInput,
        phase: &mut VsyncPhaseTracker,
    ) -> VsyncTickOutcome {
        phase.record_vsync();
        let target = input.target_ns.clamp(MIN_TARGET_NS, MAX_TARGET_NS);

        if input.last_input_ns > self.last_input_ns {
            self.last_input_ns = input.last_input_ns;
        }
        let recent_input = if self.last_input_ns > 0 && input.frame_time_ns > 0 {
            let age_ns = input.frame_time_ns.saturating_sub(self.last_input_ns);
            (-INPUT_ACTIVE_WINDOW_NS..=INPUT_ACTIVE_WINDOW_NS).contains(&age_ns)
        } else {
            false
        };

        let has_frame_ready = input.dirty || input.had_activity || input.needs_present;
        let active =
            has_frame_ready || input.imports_retrying || input.has_wayland_work || recent_input;
        let keep_armed = phase.should_keep_armed(active);

        let measured_work_ns =
            if input.actual_work_ns > 0 && input.actual_work_ns <= MAX_VALID_WORK_NS {
                input.actual_work_ns.min(MAX_REPORTED_WORK_NS)
            } else {
                0
            };

        let reported_work_ns = if input.imports_retrying {
            measured_work_ns.max(self.next_missed_overrun(target))
        } else if has_frame_ready || measured_work_ns > 0 {
            self.missed_streak = 0;
            measured_work_ns
        } else if input.has_wayland_work {
            self.next_missed_overrun(target)
        } else {
            self.missed_streak = 0;
            0
        };

        let idle_cooldown = if !keep_armed && !self.in_idle {
            self.in_idle = true;
            self.missed_streak = 0;
            true
        } else {
            if active || reported_work_ns > 0 {
                self.in_idle = false;
            }
            false
        };

        VsyncTickOutcome {
            keep_armed,
            idle_cooldown,
            reported_work_ns,
        }
    }
}
