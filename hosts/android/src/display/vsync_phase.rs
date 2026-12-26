/// Consecutive idle VSync ticks to stay armed after the last active frame or callback.
pub const IDLE_VSYNC_KEEPALIVE: u8 = 3;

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

        let ts = if candidate_ns > 0 {
            let clamped = if self.last_ts_ns > 0 && candidate_ns <= self.last_ts_ns {
                self.last_ts_ns.saturating_add(1)
            } else {
                candidate_ns
            };
            self.last_ts_ns = clamped;
            clamped
        } else if self.last_ts_ns > 0 {
            self.last_ts_ns = self.last_ts_ns.saturating_add(1);
            self.last_ts_ns
        } else {
            0
        };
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
