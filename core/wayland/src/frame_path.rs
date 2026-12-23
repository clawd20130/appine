//! Which path each presented frame's new pixels took: a GPU copy from an imported dma-buf, or
//! a CPU upload (`glTexImage2D`/`glTexSubImage2D`). The Android renderer counts them and logs
//! [`FramePathStats::log_line`], so a device run can show whether the CPU copy is gone.

/// What the uploads before one presented frame did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FrameUploads {
    /// dma-buf layers copied on the GPU from their imported image, with no CPU upload.
    pub import_layers: u32,
    /// `wl_shm` layers uploaded from CPU memory.
    pub copy_layers: u32,
    /// dma-buf layers uploaded from a CPU lock of their buffer (no EGL import).
    pub cpu_layers: u32,
    /// Bytes of the rectangles uploaded from CPU memory (`glTexImage2D`/`glTexSubImage2D`).
    pub upload_bytes: u64,
    /// Bytes the imported layers did not upload: width × height × 4 each.
    pub avoided_bytes: u64,
    /// dma-buf layers left for a later frame because their fence had not signaled.
    pub fence_waits: u32,
    /// dma-buf layers whose EGL import failed, which then took the CPU path.
    pub import_failures: u32,
}

impl FrameUploads {
    pub fn add(&mut self, other: &Self) {
        self.import_layers += other.import_layers;
        self.copy_layers += other.copy_layers;
        self.cpu_layers += other.cpu_layers;
        self.upload_bytes += other.upload_bytes;
        self.avoided_bytes += other.avoided_bytes;
        self.fence_waits += other.fence_waits;
        self.import_failures += other.import_failures;
    }
}

/// Presented frames by path, and the sums of their [`FrameUploads`], since the last log line.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FramePathStats {
    pub frames: u64,
    /// Frames whose new pixels all came through import.
    pub import: u64,
    /// Frames whose new pixels all came through CPU uploads (`wl_shm` or the dma-buf CPU path).
    pub copy: u64,
    /// Frames with both.
    pub mixed: u64,
    /// Frames with no new pixels (a move, a cursor, a restack).
    pub redraw: u64,
    pub import_layers: u64,
    pub copy_layers: u64,
    pub cpu_layers: u64,
    pub upload_bytes: u64,
    pub avoided_bytes: u64,
    pub fence_waits: u64,
    pub import_failures: u64,
}

impl FramePathStats {
    /// Counts one presented frame.
    pub fn record(&mut self, frame: &FrameUploads) {
        self.frames += 1;
        let imported = frame.import_layers > 0;
        let copied = frame.copy_layers > 0 || frame.cpu_layers > 0;
        match (imported, copied) {
            (true, false) => self.import += 1,
            (false, true) => self.copy += 1,
            (true, true) => self.mixed += 1,
            (false, false) => self.redraw += 1,
        }
        self.import_layers += u64::from(frame.import_layers);
        self.copy_layers += u64::from(frame.copy_layers);
        self.cpu_layers += u64::from(frame.cpu_layers);
        self.upload_bytes += frame.upload_bytes;
        self.avoided_bytes += frame.avoided_bytes;
        self.fence_waits += u64::from(frame.fence_waits);
        self.import_failures += u64::from(frame.import_failures);
    }

    /// The line logged for a window of `secs` seconds.
    pub fn log_line(&self, secs: f64) -> String {
        format!(
            "appine-display: frames={} import={} copy={} mixed={} redraw={} import_layers={} \
             copy_layers={} cpu_layers={} upload_bytes={} avoided_bytes={} fence_waits={} \
             import_failures={} secs={secs:.1}",
            self.frames,
            self.import,
            self.copy,
            self.mixed,
            self.redraw,
            self.import_layers,
            self.copy_layers,
            self.cpu_layers,
            self.upload_bytes,
            self.avoided_bytes,
            self.fence_waits,
            self.import_failures,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_classified_by_the_paths_their_layers_took() {
        let mut stats = FramePathStats::default();
        let import = FrameUploads {
            import_layers: 1,
            avoided_bytes: 64,
            ..FrameUploads::default()
        };
        let shm = FrameUploads {
            copy_layers: 2,
            upload_bytes: 32,
            ..FrameUploads::default()
        };
        let cpu = FrameUploads {
            cpu_layers: 1,
            upload_bytes: 16,
            import_failures: 1,
            ..FrameUploads::default()
        };
        let mut mixed = import;
        mixed.add(&shm);
        let wait = FrameUploads {
            fence_waits: 1,
            ..FrameUploads::default()
        };
        for frame in [
            import,
            import,
            shm,
            cpu,
            mixed,
            wait,
            FrameUploads::default(),
        ] {
            stats.record(&frame);
        }
        assert_eq!(
            stats,
            FramePathStats {
                frames: 7,
                import: 2,
                copy: 2,
                mixed: 1,
                redraw: 2,
                import_layers: 3,
                copy_layers: 4,
                cpu_layers: 1,
                upload_bytes: 80,
                avoided_bytes: 192,
                fence_waits: 1,
                import_failures: 1,
            }
        );
        assert_eq!(
            stats.log_line(5.04),
            "appine-display: frames=7 import=2 copy=2 mixed=1 redraw=2 import_layers=3 \
             copy_layers=4 cpu_layers=1 upload_bytes=80 avoided_bytes=192 fence_waits=1 \
             import_failures=1 secs=5.0"
        );
    }
}
