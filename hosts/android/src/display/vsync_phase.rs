/// Consecutive idle VSync ticks to stay armed after the last active frame or callback.
pub const IDLE_VSYNC_KEEPALIVE: u8 = 3;

#[derive(Debug, Default)]
pub struct VsyncPhaseTracker {
    seq: u64,
    last_ts_ns: i64,
    idle_ticks_remaining: u8,
}

impl VsyncPhaseTracker {
    /// Computes a strictly monotonic `CLOCK_MONOTONIC` presentation timestamp (in nanoseconds) and
    /// the next monotonic sequence counter for `wp_presentation_feedback`.
    ///
    /// Reports Choreographer's actual hardware VSync `frame_time_ns` (`<= now`), clamped so
    /// alternating VSync-driven and `dirty`-driven renders never move backwards in time.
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
