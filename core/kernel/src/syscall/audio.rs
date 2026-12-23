//! Virtual ALSA syscalls (`/dev/snd/controlC0`, `/dev/snd/pcmC0D0p`, `/dev/snd/pcmC0D0c`,
//! `/dev/snd/timer`).
//!
//! Uses Linux 6.12 aarch64 UAPI layouts (`include/uapi/sound/asound.h`). All host audio backend
//! calls (`capture_access`, `open_playback`, `open_capture`, `start`, `stop`, `pause`, `close`)
//! execute outside the BKL.

mod control;
mod hw_params;
mod pcm;
#[cfg(test)]
mod tests;
mod timer;

pub(crate) use control::AlsaControlFile;
pub(super) use control::{control_ioctl, control_read, open_control};
pub(crate) use pcm::AlsaPcmFile;
pub(super) use pcm::{open_pcm, pcm_ioctl, pcm_read_slice, pcm_write_slice};
pub(crate) use timer::AlsaTimerFile;
pub(super) use timer::{open_timer, timer_ioctl, timer_read};

// ---- Linux aarch64 ALSA UAPI constants ----

const SNDRV_CTL_VERSION: u32 = 0x0002_0009;
const SNDRV_PCM_VERSION: u32 = 0x0002_0011;
const SNDRV_TIMER_VERSION: u32 = 0x0002_0007;

// Control ioctls ('U')
const SNDRV_CTL_IOCTL_PVERSION: u32 = 0x8004_5500;
const SNDRV_CTL_IOCTL_CARD_INFO: u32 = 0x8178_5501;
const SNDRV_CTL_IOCTL_ELEM_LIST: u32 = 0xc050_5510;
const SNDRV_CTL_IOCTL_ELEM_INFO: u32 = 0xc110_5511;
const SNDRV_CTL_IOCTL_ELEM_READ: u32 = 0xc4c8_5512;
const SNDRV_CTL_IOCTL_ELEM_WRITE: u32 = 0xc4c8_5513;
const SNDRV_CTL_IOCTL_SUBSCRIBE_EVENTS: u32 = 0xc004_5516;
const SNDRV_CTL_IOCTL_TLV_READ: u32 = 0xc008_551a;
const SNDRV_CTL_IOCTL_HWDEP_NEXT_DEVICE: u32 = 0x8004_5520;
const SNDRV_CTL_IOCTL_PCM_NEXT_DEVICE: u32 = 0x8004_5530;
const SNDRV_CTL_IOCTL_PCM_INFO: u32 = 0xc120_5531;
const SNDRV_CTL_IOCTL_PCM_PREFER_SUBDEVICE: u32 = 0x4004_5532;
const SNDRV_CTL_IOCTL_RAWMIDI_NEXT_DEVICE: u32 = 0x8004_5540;

const SNDRV_CTL_ELEM_IFACE_MIXER: u32 = 2;
const SNDRV_CTL_ELEM_IFACE_PCM: u32 = 3;
const SNDRV_CTL_ELEM_TYPE_BOOLEAN: u32 = 1;
const SNDRV_CTL_ELEM_TYPE_INTEGER: u32 = 2;
const SNDRV_CTL_ELEM_ACCESS_READ: u32 = 1 << 0;
const SNDRV_CTL_ELEM_ACCESS_WRITE: u32 = 1 << 1;
const SNDRV_CTL_ELEM_ACCESS_READWRITE: u32 =
    SNDRV_CTL_ELEM_ACCESS_READ | SNDRV_CTL_ELEM_ACCESS_WRITE;
const SNDRV_CTL_ELEM_ACCESS_TLV_READ: u32 = 1 << 4;
const SNDRV_CTL_EVENT_ELEM: u32 = 0;
const SNDRV_CTL_EVENT_MASK_VALUE: u32 = 1 << 0;

const SNDRV_CTL_TLVT_CONTAINER: u32 = 0;
const SNDRV_CTL_TLVT_DB_MINMAX_MUTE: u32 = 5;
const SNDRV_CTL_TLVT_CHMAP_FIXED: u32 = 0x0101;
const SNDRV_CHMAP_MONO: u32 = 2;
const SNDRV_CHMAP_FL: u32 = 3;
const SNDRV_CHMAP_FR: u32 = 4;
const SNDRV_CHMAP_LAST: i64 = 36;

// PCM ioctls ('A')
const SNDRV_PCM_IOCTL_PVERSION: u32 = 0x8004_4100;
const SNDRV_PCM_IOCTL_INFO: u32 = 0x8120_4101;
const SNDRV_PCM_IOCTL_TSTAMP: u32 = 0x4004_4102;
const SNDRV_PCM_IOCTL_TTSTAMP: u32 = 0x4004_4103;
const SNDRV_PCM_IOCTL_USER_PVERSION: u32 = 0x4004_4104;
const SNDRV_PCM_IOCTL_HW_REFINE: u32 = 0xc260_4110;
const SNDRV_PCM_IOCTL_HW_PARAMS: u32 = 0xc260_4111;
const SNDRV_PCM_IOCTL_HW_FREE: u32 = 0x0000_4112;
const SNDRV_PCM_IOCTL_SW_PARAMS: u32 = 0xc088_4113;
const SNDRV_PCM_IOCTL_STATUS: u32 = 0x8098_4120;
const SNDRV_PCM_IOCTL_DELAY: u32 = 0x8008_4121;
const SNDRV_PCM_IOCTL_HWSYNC: u32 = 0x0000_4122;
const SNDRV_PCM_IOCTL_SYNC_PTR: u32 = 0xc088_4123;
const SNDRV_PCM_IOCTL_STATUS_EXT: u32 = 0xc098_4124;
const SNDRV_PCM_IOCTL_CHANNEL_INFO: u32 = 0x8018_4132;
const SNDRV_PCM_IOCTL_PREPARE: u32 = 0x0000_4140;
const SNDRV_PCM_IOCTL_RESET: u32 = 0x0000_4141;
const SNDRV_PCM_IOCTL_START: u32 = 0x0000_4142;
const SNDRV_PCM_IOCTL_DROP: u32 = 0x0000_4143;
const SNDRV_PCM_IOCTL_DRAIN: u32 = 0x0000_4144;
const SNDRV_PCM_IOCTL_PAUSE: u32 = 0x4004_4145;
const SNDRV_PCM_IOCTL_REWIND: u32 = 0x4008_4146;
const SNDRV_PCM_IOCTL_RESUME: u32 = 0x0000_4147;
const SNDRV_PCM_IOCTL_XRUN: u32 = 0x0000_4148;
const SNDRV_PCM_IOCTL_FORWARD: u32 = 0x4008_4149;
const SNDRV_PCM_IOCTL_WRITEI_FRAMES: u32 = 0x4018_4150;
const SNDRV_PCM_IOCTL_READI_FRAMES: u32 = 0x8018_4151;
const SNDRV_PCM_IOCTL_UNLINK: u32 = 0x0000_4161;

pub(crate) const SNDRV_PCM_MMAP_OFFSET_DATA: u64 = 0x0000_0000;
pub(crate) const SNDRV_PCM_MMAP_OFFSET_STATUS: u64 = 0x8000_0000;
pub(crate) const SNDRV_PCM_MMAP_OFFSET_CONTROL: u64 = 0x8100_0000;

#[cfg(test)]
const SNDRV_PCM_STREAM_PLAYBACK: u32 = 0;
#[cfg(test)]
const SNDRV_PCM_STREAM_CAPTURE: u32 = 1;

const SNDRV_PCM_ACCESS_MMAP_INTERLEAVED: u32 = 0;
const SNDRV_PCM_ACCESS_RW_INTERLEAVED: u32 = 3;
const SNDRV_PCM_SUBFORMAT_STD: u32 = 0;

const SNDRV_PCM_INFO_MMAP: u32 = 0x0000_0001;
const SNDRV_PCM_INFO_MMAP_VALID: u32 = 0x0000_0002;
const SNDRV_PCM_INFO_INTERLEAVED: u32 = 0x0000_0100;
const SNDRV_PCM_INFO_BLOCK_TRANSFER: u32 = 0x0001_0000;
const SNDRV_PCM_INFO_RESUME: u32 = 0x0004_0000;
const SNDRV_PCM_INFO_PAUSE: u32 = 0x0008_0000;
const SNDRV_PCM_INFO_NO_PERIOD_WAKEUP: u32 = 0x0080_0000;

const PCM_INFO_FLAGS: u32 = SNDRV_PCM_INFO_MMAP
    | SNDRV_PCM_INFO_MMAP_VALID
    | SNDRV_PCM_INFO_INTERLEAVED
    | SNDRV_PCM_INFO_BLOCK_TRANSFER
    | SNDRV_PCM_INFO_PAUSE
    | SNDRV_PCM_INFO_RESUME
    | SNDRV_PCM_INFO_NO_PERIOD_WAKEUP;

const SNDRV_PCM_SYNC_PTR_HWSYNC: u32 = 1 << 0;
const SNDRV_PCM_SYNC_PTR_APPL: u32 = 1 << 1;
const SNDRV_PCM_SYNC_PTR_AVAIL_MIN: u32 = 1 << 2;

// HW param indices
const HW_PARAM_ACCESS: usize = 0;
const HW_PARAM_FORMAT: usize = 1;
const HW_PARAM_SUBFORMAT: usize = 2;

const HW_INTERVAL_FIRST: usize = 8;
const IV_SAMPLE_BITS: usize = 0; // param 8
const IV_FRAME_BITS: usize = 1; // param 9
const IV_CHANNELS: usize = 2; // param 10
const IV_RATE: usize = 3; // param 11
const IV_PERIOD_TIME: usize = 4; // param 12
const IV_PERIOD_SIZE: usize = 5; // param 13
const IV_PERIOD_BYTES: usize = 6; // param 14
const IV_PERIODS: usize = 7; // param 15
const IV_BUFFER_TIME: usize = 8; // param 16
const IV_BUFFER_SIZE: usize = 9; // param 17
const IV_BUFFER_BYTES: usize = 10; // param 18
const IV_TICK_TIME: usize = 11; // param 19

// Hardware capability bounds (docs/audio.md)
const MIN_CHANNELS: u32 = 1;
const MAX_CHANNELS: u32 = 2;
const MIN_RATE: u32 = 8_000;
const MAX_RATE: u32 = 192_000;
const MIN_PERIOD_TIME_US: u32 = 2_000;
const MAX_PERIOD_TIME_US: u32 = 500_000;
const MIN_PERIOD_FRAMES: u32 = 64;
const MAX_PERIOD_FRAMES: u32 = 16_384;
const MIN_PERIODS: u32 = 2;
const MAX_PERIODS: u32 = 16;
const MIN_BUFFER_FRAMES: u32 = 128;
const MAX_BUFFER_FRAMES: u32 = 131_072;

// Timer ioctls ('T')
const SNDRV_TIMER_IOCTL_PVERSION: u32 = 0x8004_5400;
const SNDRV_TIMER_IOCTL_NEXT_DEVICE: u32 = 0xc014_5401;
const SNDRV_TIMER_IOCTL_TREAD_OLD: u32 = 0x4004_5402;
const SNDRV_TIMER_IOCTL_GINFO: u32 = 0xc0f8_5403;
const SNDRV_TIMER_IOCTL_GPARAMS: u32 = 0x4048_5404;
const SNDRV_TIMER_IOCTL_GSTATUS: u32 = 0xc050_5405;
const SNDRV_TIMER_IOCTL_SELECT: u32 = 0x4034_5410;
const SNDRV_TIMER_IOCTL_INFO: u32 = 0x80e8_5411;
const SNDRV_TIMER_IOCTL_PARAMS: u32 = 0x4050_5412;
const SNDRV_TIMER_IOCTL_STATUS: u32 = 0x8060_5414;
const SNDRV_TIMER_IOCTL_START: u32 = 0x0000_54a0;
const SNDRV_TIMER_IOCTL_STOP: u32 = 0x0000_54a1;
const SNDRV_TIMER_IOCTL_CONTINUE: u32 = 0x0000_54a2;
const SNDRV_TIMER_IOCTL_PAUSE: u32 = 0x0000_54a3;
const SNDRV_TIMER_IOCTL_TREAD64: u32 = 0x4004_54a4;

const SNDRV_TIMER_CLASS_NONE: i32 = -1;
const SNDRV_TIMER_CLASS_GLOBAL: i32 = 1;
const SNDRV_TIMER_SCLASS_NONE: i32 = 0;
const SNDRV_TIMER_GLOBAL_SYSTEM: i32 = 0;
const SNDRV_TIMER_PSFLG_AUTO: u32 = 1 << 0;
const SNDRV_TIMER_EVENT_TICK: u32 = 1;
const SYSTEM_TIMER_RESOLUTION_NS: u64 = 1_000_000; // 1000.000 us

// Poll bits matching syscall/poll.rs
const POLLIN: i16 = 0x001;
const POLLOUT: i16 = 0x004;
const POLLERR: i16 = 0x008;
const POLLRDNORM: i16 = 0x040;
const POLLWRNORM: i16 = 0x100;

// ---- Byte helpers ----

fn r_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn r_i32(b: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(b[off..off + 4].try_into().unwrap())
}

fn r_u64(b: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn r_i64(b: &[u8], off: usize) -> i64 {
    i64::from_le_bytes(b[off..off + 8].try_into().unwrap())
}

fn w_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn w_i32(b: &mut [u8], off: usize, v: i32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn w_u64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn w_i64(b: &mut [u8], off: usize, v: i64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn w_cstr(dst: &mut [u8], s: &[u8]) {
    dst.fill(0);
    let n = s.len().min(dst.len().saturating_sub(1));
    dst[..n].copy_from_slice(&s[..n]);
}

fn cstr_bytes(src: &[u8]) -> &[u8] {
    let end = src.iter().position(|&b| b == 0).unwrap_or(src.len());
    &src[..end]
}
