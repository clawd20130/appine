//! ALSA PCM hardware parameter constraint solver (`HW_REFINE` / `HW_PARAMS`).

use super::*;
use crate::audio::{Direction, LatencyHint, SampleFormat, StreamParams};
use crate::errno::Errno;

#[derive(Clone, Copy, PartialEq, Eq)]
struct SndMask {
    bits: [u32; 8],
}

impl SndMask {
    fn read(buf: &[u8], idx: usize) -> Self {
        let base = 4 + idx * 32;
        let mut bits = [0u32; 8];
        for (i, w) in bits.iter_mut().enumerate() {
            *w = r_u32(buf, base + i * 4);
        }
        Self { bits }
    }

    fn write(&self, buf: &mut [u8], idx: usize) {
        let base = 4 + idx * 32;
        for (i, &w) in self.bits.iter().enumerate() {
            w_u32(buf, base + i * 4, w);
        }
    }

    fn test(&self, bit: u32) -> bool {
        let w = (bit / 32) as usize;
        w < 8 && (self.bits[w] & (1u32 << (bit % 32))) != 0
    }

    fn set(&mut self, bit: u32) {
        let w = (bit / 32) as usize;
        if w < 8 {
            self.bits[w] |= 1u32 << (bit % 32);
        }
    }

    fn clear(&mut self, bit: u32) {
        let w = (bit / 32) as usize;
        if w < 8 {
            self.bits[w] &= !(1u32 << (bit % 32));
        }
    }

    fn empty(&self) -> bool {
        self.bits.iter().all(|&w| w == 0)
    }

    fn first_bit(&self) -> Option<u32> {
        for (i, &w) in self.bits.iter().enumerate() {
            if w != 0 {
                return Some((i as u32) * 32 + w.trailing_zeros());
            }
        }
        None
    }

    fn single_bit(&self) -> Option<u32> {
        let total: u32 = self.bits.iter().map(|w| w.count_ones()).sum();
        if total == 1 { self.first_bit() } else { None }
    }

    fn set_only(&mut self, bit: u32) {
        self.bits = [0; 8];
        self.set(bit);
    }

    fn intersect(&mut self, other: &Self) -> bool {
        let mut changed = false;
        for i in 0..8 {
            let v = self.bits[i] & other.bits[i];
            if v != self.bits[i] {
                self.bits[i] = v;
                changed = true;
            }
        }
        changed
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct SndInterval {
    pub(super) min: u32,
    pub(super) max: u32,
    openmin: bool,
    openmax: bool,
    integer: bool,
    empty: bool,
}

impl SndInterval {
    pub(super) fn read(buf: &[u8], idx: usize) -> Self {
        let base = 260 + idx * 12;
        let min = r_u32(buf, base);
        let max = r_u32(buf, base + 4);
        let flags = r_u32(buf, base + 8);
        Self {
            min,
            max,
            openmin: flags & 1 != 0,
            openmax: flags & 2 != 0,
            integer: flags & 4 != 0,
            empty: flags & 8 != 0,
        }
    }

    fn write(&self, buf: &mut [u8], idx: usize) {
        let base = 260 + idx * 12;
        w_u32(buf, base, self.min);
        w_u32(buf, base + 4, self.max);
        let flags = (u32::from(self.openmin))
            | (u32::from(self.openmax) << 1)
            | (u32::from(self.integer) << 2)
            | (u32::from(self.empty) << 3);
        w_u32(buf, base + 8, flags);
    }

    fn range(min: u32, max: u32, integer: bool) -> Self {
        Self {
            min,
            max,
            openmin: false,
            openmax: false,
            integer,
            empty: min > max,
        }
    }

    fn single(v: u32) -> Self {
        Self::range(v, v, true)
    }

    fn check_empty(&mut self) -> Result<(), Errno> {
        if self.integer {
            if self.openmin {
                if self.min == u32::MAX {
                    self.empty = true;
                    return Err(Errno::EINVAL);
                }
                self.min += 1;
                self.openmin = false;
            }
            if self.openmax {
                if self.max == 0 {
                    self.empty = true;
                    return Err(Errno::EINVAL);
                }
                self.max -= 1;
                self.openmax = false;
            }
        }
        if self.min > self.max || (self.min == self.max && (self.openmin || self.openmax)) {
            self.empty = true;
            return Err(Errno::EINVAL);
        }
        Ok(())
    }

    fn refine(&mut self, bound: &Self) -> Result<bool, Errno> {
        if self.empty || bound.empty {
            self.empty = true;
            return Err(Errno::EINVAL);
        }
        let prev = *self;
        if self.min < bound.min {
            self.min = bound.min;
            self.openmin = bound.openmin;
        } else if self.min == bound.min && !self.openmin {
            self.openmin = bound.openmin;
        }
        if self.max > bound.max {
            self.max = bound.max;
            self.openmax = bound.openmax;
        } else if self.max == bound.max && !self.openmax {
            self.openmax = bound.openmax;
        }
        if !self.integer && bound.integer {
            self.integer = true;
        }
        self.check_empty()?;
        Ok(*self != prev)
    }

    fn make_integer(&mut self) -> Result<bool, Errno> {
        let prev = *self;
        self.integer = true;
        self.check_empty()?;
        Ok(*self != prev)
    }

    fn mul(a: &Self, b: &Self) -> Self {
        if a.empty || b.empty {
            return Self {
                min: 0,
                max: 0,
                openmin: false,
                openmax: false,
                integer: false,
                empty: true,
            };
        }
        let min_v = (a.min as u128) * (b.min as u128);
        let max_v = (a.max as u128) * (b.max as u128);
        let min = min_v.min(u32::MAX as u128) as u32;
        let max = max_v.min(u32::MAX as u128) as u32;
        Self {
            min,
            max,
            openmin: (a.openmin || b.openmin) && min_v <= u32::MAX as u128,
            openmax: (a.openmax || b.openmax) && max_v <= u32::MAX as u128,
            integer: a.integer && b.integer,
            empty: false,
        }
    }

    fn div(a: &Self, b: &Self) -> Self {
        if a.empty || b.empty || b.max == 0 {
            return Self {
                min: 0,
                max: 0,
                openmin: false,
                openmax: false,
                integer: false,
                empty: true,
            };
        }
        let min_num = a.min as u128;
        let min_den = b.max as u128;
        let min_q = min_num / min_den;
        let min_rem = min_num % min_den;
        let min = min_q.min(u32::MAX as u128) as u32;
        let openmin = min_rem != 0 || a.openmin || b.openmax;

        let (max, openmax) = if b.min == 0 {
            (u32::MAX, false)
        } else {
            let max_num = a.max as u128;
            let max_den = b.min as u128;
            let max_q = max_num / max_den;
            let max_rem = max_num % max_den;
            if max_q >= u32::MAX as u128 {
                (u32::MAX, false)
            } else if max_rem != 0 {
                ((max_q + 1) as u32, true)
            } else {
                (max_q as u32, a.openmax || b.openmin)
            }
        };
        Self {
            min,
            max,
            openmin,
            openmax,
            integer: false,
            empty: false,
        }
    }

    fn muldivk(a: &Self, b: &Self, k: u64) -> Self {
        if a.empty || b.empty || k == 0 {
            return Self {
                min: 0,
                max: 0,
                openmin: false,
                openmax: false,
                integer: false,
                empty: true,
            };
        }
        let k = k as u128;
        let min_num = (a.min as u128) * (b.min as u128);
        let min_q = min_num / k;
        let min_rem = min_num % k;
        let min = min_q.min(u32::MAX as u128) as u32;
        let openmin = (min_rem != 0 || a.openmin || b.openmin) && min_q <= u32::MAX as u128;

        let max_num = (a.max as u128) * (b.max as u128);
        let max_q = max_num / k;
        let max_rem = max_num % k;
        let (max, openmax) = if max_q >= u32::MAX as u128 {
            (u32::MAX, false)
        } else if max_rem != 0 {
            ((max_q + 1) as u32, true)
        } else {
            (max_q as u32, a.openmax || b.openmax)
        };
        Self {
            min,
            max,
            openmin,
            openmax,
            integer: false,
            empty: false,
        }
    }

    fn mulkdiv(a: &Self, k: u64, b: &Self) -> Self {
        if a.empty || b.empty || b.max == 0 {
            return Self {
                min: 0,
                max: 0,
                openmin: false,
                openmax: false,
                integer: false,
                empty: true,
            };
        }
        let k = k as u128;
        let min_num = (a.min as u128) * k;
        let min_den = b.max as u128;
        let min_q = min_num / min_den;
        let min_rem = min_num % min_den;
        let min = min_q.min(u32::MAX as u128) as u32;
        let openmin = (min_rem != 0 || a.openmin || b.openmax) && min_q <= u32::MAX as u128;

        let (max, openmax) = if b.min == 0 {
            (u32::MAX, false)
        } else {
            let max_num = (a.max as u128) * k;
            let max_den = b.min as u128;
            let max_q = max_num / max_den;
            let max_rem = max_num % max_den;
            if max_q >= u32::MAX as u128 {
                (u32::MAX, false)
            } else if max_rem != 0 {
                ((max_q + 1) as u32, true)
            } else {
                (max_q as u32, a.openmax || b.openmin)
            }
        };
        Self {
            min,
            max,
            openmin,
            openmax,
            integer: false,
            empty: false,
        }
    }
}

pub(super) struct HwParams {
    masks: [SndMask; 3],
    ivs: [SndInterval; 12],
}

impl HwParams {
    pub(super) fn from_bytes(buf: &[u8; 608]) -> Self {
        Self {
            masks: [
                SndMask::read(buf, 0),
                SndMask::read(buf, 1),
                SndMask::read(buf, 2),
            ],
            ivs: std::array::from_fn(|i| SndInterval::read(buf, i)),
        }
    }

    pub(super) fn write_to(&self, buf: &mut [u8; 608], orig: &Self) {
        let mut cmask = 0u32;
        for i in 0..3 {
            self.masks[i].write(buf, i);
            if self.masks[i] != orig.masks[i] {
                cmask |= 1u32 << i;
            }
        }
        for i in 0..12 {
            self.ivs[i].write(buf, i);
            if self.ivs[i] != orig.ivs[i] {
                cmask |= 1u32 << (HW_INTERVAL_FIRST + i);
            }
        }
        w_u32(buf, 512, 0); // rmask = 0
        w_u32(buf, 516, cmask);
        w_u32(buf, 520, PCM_INFO_FLAGS);
        let msbits = self.masks[HW_PARAM_FORMAT]
            .single_bit()
            .and_then(SampleFormat::from_alsa_format)
            .map_or(0, SampleFormat::sig_bits);
        w_u32(buf, 524, msbits);
        let rate_iv = self.ivs[IV_RATE];
        if rate_iv.min == rate_iv.max && !rate_iv.openmin && !rate_iv.openmax {
            w_u32(buf, 528, rate_iv.min);
            w_u32(buf, 532, 1);
        } else {
            w_u32(buf, 528, 0);
            w_u32(buf, 532, 0);
        }
        w_u64(buf, 536, 0); // fifo_size
    }

    pub(super) fn refine(&mut self) -> Result<(), Errno> {
        let mut access_cap = SndMask { bits: [0; 8] };
        access_cap.set(SNDRV_PCM_ACCESS_MMAP_INTERLEAVED);
        access_cap.set(SNDRV_PCM_ACCESS_RW_INTERLEAVED);
        self.masks[HW_PARAM_ACCESS].intersect(&access_cap);
        if self.masks[HW_PARAM_ACCESS].empty() {
            return Err(Errno::EINVAL);
        }

        let mut fmt_cap = SndMask { bits: [0; 8] };
        for f in SampleFormat::ALL {
            fmt_cap.set(f.alsa_format());
        }
        self.masks[HW_PARAM_FORMAT].intersect(&fmt_cap);
        if self.masks[HW_PARAM_FORMAT].empty() {
            return Err(Errno::EINVAL);
        }

        let mut sub_cap = SndMask { bits: [0; 8] };
        sub_cap.set(SNDRV_PCM_SUBFORMAT_STD);
        self.masks[HW_PARAM_SUBFORMAT].intersect(&sub_cap);
        if self.masks[HW_PARAM_SUBFORMAT].empty() {
            return Err(Errno::EINVAL);
        }

        // Fixed hardware bounds
        self.ivs[IV_CHANNELS].refine(&SndInterval::range(MIN_CHANNELS, MAX_CHANNELS, true))?;
        self.ivs[IV_RATE].refine(&SndInterval::range(MIN_RATE, MAX_RATE, true))?;
        self.ivs[IV_PERIOD_TIME].refine(&SndInterval::range(
            MIN_PERIOD_TIME_US,
            MAX_PERIOD_TIME_US,
            false,
        ))?;
        self.ivs[IV_PERIOD_SIZE].refine(&SndInterval::range(
            MIN_PERIOD_FRAMES,
            MAX_PERIOD_FRAMES,
            true,
        ))?;
        self.ivs[IV_PERIODS].refine(&SndInterval::range(MIN_PERIODS, MAX_PERIODS, true))?;
        self.ivs[IV_BUFFER_SIZE].refine(&SndInterval::range(
            MIN_BUFFER_FRAMES,
            MAX_BUFFER_FRAMES,
            true,
        ))?;
        self.ivs[IV_SAMPLE_BITS].make_integer()?;
        self.ivs[IV_FRAME_BITS].make_integer()?;
        self.ivs[IV_PERIOD_BYTES].make_integer()?;
        self.ivs[IV_BUFFER_BYTES].make_integer()?;

        for _ in 0..64 {
            let mut changed = false;

            // FORMAT <-> SAMPLE_BITS
            let mut min_bits = u32::MAX;
            let mut max_bits = 0u32;
            for f in SampleFormat::ALL {
                if self.masks[HW_PARAM_FORMAT].test(f.alsa_format()) {
                    let b = f.physical_bits();
                    min_bits = min_bits.min(b);
                    max_bits = max_bits.max(b);
                }
            }
            if min_bits > max_bits {
                return Err(Errno::EINVAL);
            }
            changed |=
                self.ivs[IV_SAMPLE_BITS].refine(&SndInterval::range(min_bits, max_bits, true))?;

            let sb = self.ivs[IV_SAMPLE_BITS];
            for f in SampleFormat::ALL {
                let bit = f.alsa_format();
                if self.masks[HW_PARAM_FORMAT].test(bit) {
                    let b = f.physical_bits();
                    if b < sb.min || b > sb.max {
                        self.masks[HW_PARAM_FORMAT].clear(bit);
                        changed = true;
                    }
                }
            }
            if self.masks[HW_PARAM_FORMAT].empty() {
                return Err(Errno::EINVAL);
            }

            // FRAME_BITS = SAMPLE_BITS * CHANNELS
            let fb_b = SndInterval::mul(&self.ivs[IV_SAMPLE_BITS], &self.ivs[IV_CHANNELS]);
            changed |= self.ivs[IV_FRAME_BITS].refine(&fb_b)?;
            let sb_b = SndInterval::div(&self.ivs[IV_FRAME_BITS], &self.ivs[IV_CHANNELS]);
            changed |= self.ivs[IV_SAMPLE_BITS].refine(&sb_b)?;
            let ch_b = SndInterval::div(&self.ivs[IV_FRAME_BITS], &self.ivs[IV_SAMPLE_BITS]);
            changed |= self.ivs[IV_CHANNELS].refine(&ch_b)?;

            // PERIOD_BYTES = PERIOD_SIZE * FRAME_BITS / 8
            let pb_b = SndInterval::muldivk(&self.ivs[IV_PERIOD_SIZE], &self.ivs[IV_FRAME_BITS], 8);
            changed |= self.ivs[IV_PERIOD_BYTES].refine(&pb_b)?;
            let ps_b =
                SndInterval::mulkdiv(&self.ivs[IV_PERIOD_BYTES], 8, &self.ivs[IV_FRAME_BITS]);
            changed |= self.ivs[IV_PERIOD_SIZE].refine(&ps_b)?;
            let fb_b2 =
                SndInterval::mulkdiv(&self.ivs[IV_PERIOD_BYTES], 8, &self.ivs[IV_PERIOD_SIZE]);
            changed |= self.ivs[IV_FRAME_BITS].refine(&fb_b2)?;

            // BUFFER_BYTES = BUFFER_SIZE * FRAME_BITS / 8
            let bb_b = SndInterval::muldivk(&self.ivs[IV_BUFFER_SIZE], &self.ivs[IV_FRAME_BITS], 8);
            changed |= self.ivs[IV_BUFFER_BYTES].refine(&bb_b)?;
            let bs_b =
                SndInterval::mulkdiv(&self.ivs[IV_BUFFER_BYTES], 8, &self.ivs[IV_FRAME_BITS]);
            changed |= self.ivs[IV_BUFFER_SIZE].refine(&bs_b)?;
            let fb_b3 =
                SndInterval::mulkdiv(&self.ivs[IV_BUFFER_BYTES], 8, &self.ivs[IV_BUFFER_SIZE]);
            changed |= self.ivs[IV_FRAME_BITS].refine(&fb_b3)?;

            // BUFFER_SIZE = PERIOD_SIZE * PERIODS
            let bs_b2 = SndInterval::mul(&self.ivs[IV_PERIOD_SIZE], &self.ivs[IV_PERIODS]);
            changed |= self.ivs[IV_BUFFER_SIZE].refine(&bs_b2)?;
            let ps_b2 = SndInterval::div(&self.ivs[IV_BUFFER_SIZE], &self.ivs[IV_PERIODS]);
            changed |= self.ivs[IV_PERIOD_SIZE].refine(&ps_b2)?;
            let pe_b = SndInterval::div(&self.ivs[IV_BUFFER_SIZE], &self.ivs[IV_PERIOD_SIZE]);
            changed |= self.ivs[IV_PERIODS].refine(&pe_b)?;

            // BUFFER_BYTES = PERIOD_BYTES * PERIODS
            let bb_b2 = SndInterval::mul(&self.ivs[IV_PERIOD_BYTES], &self.ivs[IV_PERIODS]);
            changed |= self.ivs[IV_BUFFER_BYTES].refine(&bb_b2)?;
            let pb_b2 = SndInterval::div(&self.ivs[IV_BUFFER_BYTES], &self.ivs[IV_PERIODS]);
            changed |= self.ivs[IV_PERIOD_BYTES].refine(&pb_b2)?;
            let pe_b2 = SndInterval::div(&self.ivs[IV_BUFFER_BYTES], &self.ivs[IV_PERIOD_BYTES]);
            changed |= self.ivs[IV_PERIODS].refine(&pe_b2)?;

            // PERIOD_TIME = PERIOD_SIZE * 1_000_000 / RATE
            let pt_b =
                SndInterval::mulkdiv(&self.ivs[IV_PERIOD_SIZE], 1_000_000, &self.ivs[IV_RATE]);
            changed |= self.ivs[IV_PERIOD_TIME].refine(&pt_b)?;
            let ps_b3 =
                SndInterval::muldivk(&self.ivs[IV_PERIOD_TIME], &self.ivs[IV_RATE], 1_000_000);
            changed |= self.ivs[IV_PERIOD_SIZE].refine(&ps_b3)?;
            let rt_b = SndInterval::mulkdiv(
                &self.ivs[IV_PERIOD_SIZE],
                1_000_000,
                &self.ivs[IV_PERIOD_TIME],
            );
            changed |= self.ivs[IV_RATE].refine(&rt_b)?;

            // BUFFER_TIME = BUFFER_SIZE * 1_000_000 / RATE
            let bt_b =
                SndInterval::mulkdiv(&self.ivs[IV_BUFFER_SIZE], 1_000_000, &self.ivs[IV_RATE]);
            changed |= self.ivs[IV_BUFFER_TIME].refine(&bt_b)?;
            let bs_b3 =
                SndInterval::muldivk(&self.ivs[IV_BUFFER_TIME], &self.ivs[IV_RATE], 1_000_000);
            changed |= self.ivs[IV_BUFFER_SIZE].refine(&bs_b3)?;
            let rt_b2 = SndInterval::mulkdiv(
                &self.ivs[IV_BUFFER_SIZE],
                1_000_000,
                &self.ivs[IV_BUFFER_TIME],
            );
            changed |= self.ivs[IV_RATE].refine(&rt_b2)?;

            // BUFFER_TIME = PERIOD_TIME * PERIODS
            let bt_b2 = SndInterval::mul(&self.ivs[IV_PERIOD_TIME], &self.ivs[IV_PERIODS]);
            changed |= self.ivs[IV_BUFFER_TIME].refine(&bt_b2)?;
            let pt_b2 = SndInterval::div(&self.ivs[IV_BUFFER_TIME], &self.ivs[IV_PERIODS]);
            changed |= self.ivs[IV_PERIOD_TIME].refine(&pt_b2)?;
            let pe_b3 = SndInterval::div(&self.ivs[IV_BUFFER_TIME], &self.ivs[IV_PERIOD_TIME]);
            changed |= self.ivs[IV_PERIODS].refine(&pe_b3)?;

            if !changed {
                break;
            }
        }
        Ok(())
    }

    pub(super) fn choose(&mut self, direction: Direction) -> Result<(u32, StreamParams), Errno> {
        self.refine()?;

        // Choose single access, format, subformat.
        let access = self.masks[HW_PARAM_ACCESS]
            .first_bit()
            .ok_or(Errno::EINVAL)?;
        self.masks[HW_PARAM_ACCESS].set_only(access);
        let fmt_bit = if self.masks[HW_PARAM_FORMAT].test(SampleFormat::S16Le.alsa_format()) {
            SampleFormat::S16Le.alsa_format()
        } else {
            self.masks[HW_PARAM_FORMAT]
                .first_bit()
                .ok_or(Errno::EINVAL)?
        };
        let format = SampleFormat::from_alsa_format(fmt_bit).ok_or(Errno::EINVAL)?;
        self.masks[HW_PARAM_FORMAT].set_only(fmt_bit);
        self.masks[HW_PARAM_SUBFORMAT].set_only(SNDRV_PCM_SUBFORMAT_STD);
        self.refine()?;

        // Pin channels and rate.
        let channels = self.ivs[IV_CHANNELS].min;
        self.ivs[IV_CHANNELS].refine(&SndInterval::single(channels))?;
        self.refine()?;

        let rate = if self.ivs[IV_RATE].min <= 48_000 && self.ivs[IV_RATE].max >= 48_000 {
            48_000
        } else {
            self.ivs[IV_RATE].min
        };
        self.ivs[IV_RATE].refine(&SndInterval::single(rate))?;
        self.refine()?;

        // Pin periods (prefer 4 when unpinned for smooth buffering) and period_size.
        let periods = if self.ivs[IV_PERIODS].min <= 4 && self.ivs[IV_PERIODS].max >= 4 {
            4
        } else {
            self.ivs[IV_PERIODS].min
        };
        self.ivs[IV_PERIODS].refine(&SndInterval::single(periods))?;
        self.refine()?;

        let preferred_period = (rate / 50).max(MIN_PERIOD_FRAMES);
        let period_frames =
            preferred_period.clamp(self.ivs[IV_PERIOD_SIZE].min, self.ivs[IV_PERIOD_SIZE].max);
        self.ivs[IV_PERIOD_SIZE].refine(&SndInterval::single(period_frames))?;
        self.refine()?;

        let buffer_frames = self.ivs[IV_BUFFER_SIZE].min;
        self.ivs[IV_BUFFER_SIZE].refine(&SndInterval::single(buffer_frames))?;
        self.refine()?;

        // Collapse any remaining open intervals (period_time, buffer_time, tick_time) to integers.
        for idx in [IV_PERIOD_TIME, IV_BUFFER_TIME, IV_TICK_TIME] {
            let v = self.ivs[idx].min;
            self.ivs[idx] = SndInterval::single(v);
        }

        let period_us = (period_frames as u64 * 1_000_000) / rate.max(1) as u64;
        let buffer_us = (buffer_frames as u64 * 1_000_000) / rate.max(1) as u64;
        let latency = if period_us <= 10_000 || buffer_us <= 20_000 {
            LatencyHint::LowLatency
        } else {
            LatencyHint::Default
        };

        Ok((
            access,
            StreamParams {
                direction,
                format,
                channels,
                rate,
                period_frames,
                buffer_frames,
                latency,
            },
        ))
    }
}
