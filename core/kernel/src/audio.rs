//! Host audio interface, shared lock-free PCM ring buffer, and virtual ALSA card state.
//!
//! Parallels [`crate::gpu`]: no guest pointer crosses the host interface. For playback, guest
//! writes enter the page-aligned [`SharedRing`] either through `WRITEI_FRAMES`/`write(2)` or
//! directly via `mmap(2)`, while the host audio callback consumes frames lock-free using atomics
//! and signals a host `eventfd` for `poll`/`epoll` wakeups. Capture runs the other way: the host
//! callback produces frames into the ring and the guest reads them through
//! `READI_FRAMES`/`read(2)` or the same `mmap(2)`.

use std::collections::VecDeque;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use crate::errno::Errno;
use crate::kernel::{Tid, request_wake_object, wake};

/// Maximum number of concurrent playback substreams on `/dev/snd/pcmC0D0p`.
pub const MAX_PLAYBACK_SUBSTREAMS: usize = 16;

/// Maximum number of concurrent capture substreams on `/dev/snd/pcmC0D0c`.
pub const MAX_CAPTURE_SUBSTREAMS: usize = 16;

/// Bounded per-control-fd event queue capacity.
pub const MAX_CTL_EVENTS: usize = 64;

/// Audio stream direction: `/dev/snd/pcmC0D0p` plays, `/dev/snd/pcmC0D0c` records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    Playback,
    Capture,
}

impl Direction {
    /// Linux `SNDRV_PCM_STREAM_*` number.
    pub const fn alsa_stream(self) -> u32 {
        match self {
            Self::Playback => 0,
            Self::Capture => 1,
        }
    }

    /// Converts a Linux `SNDRV_PCM_STREAM_*` number.
    pub const fn from_alsa_stream(stream: u32) -> Option<Self> {
        match stream {
            0 => Some(Self::Playback),
            1 => Some(Self::Capture),
            _ => None,
        }
    }

    /// Number of substreams of card 0 device 0 in this direction.
    pub const fn max_substreams(self) -> usize {
        match self {
            Self::Playback => MAX_PLAYBACK_SUBSTREAMS,
            Self::Capture => MAX_CAPTURE_SUBSTREAMS,
        }
    }

    /// Stream name printed in `/proc/asound/card0/pcm0{p,c}/info` (`PLAYBACK` / `CAPTURE`).
    pub const fn proc_name(self) -> &'static str {
        match self {
            Self::Playback => "PLAYBACK",
            Self::Capture => "CAPTURE",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Playback => 0,
            Self::Capture => 1,
        }
    }
}

/// Supported guest PCM sample formats (little-endian interleaved).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleFormat {
    U8,
    S16Le,
    S24Le,
    S24_3Le,
    S32Le,
    FloatLe,
}

impl SampleFormat {
    /// Linux `SNDRV_PCM_FORMAT_*` enum number.
    pub const fn alsa_format(self) -> u32 {
        match self {
            Self::U8 => 1,
            Self::S16Le => 2,
            Self::S24Le => 6,
            Self::S32Le => 10,
            Self::FloatLe => 14,
            Self::S24_3Le => 32,
        }
    }

    /// Converts a Linux `SNDRV_PCM_FORMAT_*` number to a supported [`SampleFormat`].
    pub const fn from_alsa_format(fmt: u32) -> Option<Self> {
        match fmt {
            1 => Some(Self::U8),
            2 => Some(Self::S16Le),
            6 => Some(Self::S24Le),
            10 => Some(Self::S32Le),
            14 => Some(Self::FloatLe),
            32 => Some(Self::S24_3Le),
            _ => None,
        }
    }

    /// All supported sample formats in ALSA format-bit order.
    pub const ALL: [Self; 6] = [
        Self::U8,
        Self::S16Le,
        Self::S24Le,
        Self::S32Le,
        Self::FloatLe,
        Self::S24_3Le,
    ];

    /// Physical container width in bits per sample (ALSA `sample_bits`).
    pub const fn physical_bits(self) -> u32 {
        match self {
            Self::U8 => 8,
            Self::S16Le => 16,
            Self::S24_3Le => 24,
            Self::S24Le | Self::S32Le | Self::FloatLe => 32,
        }
    }

    /// Significant bits per sample (ALSA `msbits`).
    pub const fn sig_bits(self) -> u32 {
        match self {
            Self::U8 => 8,
            Self::S16Le => 16,
            Self::S24Le | Self::S24_3Le => 24,
            Self::S32Le | Self::FloatLe => 32,
        }
    }

    /// Physical container width in bytes per sample.
    pub const fn bytes_per_sample(self) -> usize {
        (self.physical_bits() / 8) as usize
    }

    /// Byte value used to fill silence in this format (`0x80` for unsigned `U8`, `0x00` otherwise).
    pub const fn silence_byte(self) -> u8 {
        match self {
            Self::U8 => 0x80,
            _ => 0x00,
        }
    }

    /// ALSA `/proc/asound` format name.
    pub const fn alsa_name(self) -> &'static str {
        match self {
            Self::U8 => "U8",
            Self::S16Le => "S16_LE",
            Self::S24Le => "S24_LE",
            Self::S24_3Le => "S24_3LE",
            Self::S32Le => "S32_LE",
            Self::FloatLe => "FLOAT_LE",
        }
    }
}

/// Performance / latency hint passed to the host audio backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LatencyHint {
    Default,
    LowLatency,
}

/// Parameters negotiated via `HW_PARAMS` for a host audio stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamParams {
    pub direction: Direction,
    pub format: SampleFormat,
    pub channels: u32,
    pub rate: u32,
    pub period_frames: u32,
    pub buffer_frames: u32,
    pub latency: LatencyHint,
}

impl StreamParams {
    /// Bytes per interleaved PCM frame (`bytes_per_sample * channels`).
    pub const fn frame_bytes(&self) -> usize {
        self.format.bytes_per_sample() * self.channels as usize
    }

    /// Total byte length of the PCM ring buffer (`buffer_frames * frame_bytes`).
    pub fn buffer_bytes(&self) -> Option<usize> {
        (self.buffer_frames as usize).checked_mul(self.frame_bytes())
    }
}

/// Linux `SNDRV_PCM_STATE_*` constants shared between kernel syscalls and the host RT callback.
pub mod pcm_state {
    pub const OPEN: u32 = 0;
    pub const SETUP: u32 = 1;
    pub const PREPARED: u32 = 2;
    pub const RUNNING: u32 = 3;
    pub const XRUN: u32 = 4;
    pub const DRAINING: u32 = 5;
    pub const PAUSED: u32 = 6;
    pub const SUSPENDED: u32 = 7;
    pub const DISCONNECTED: u32 = 8;

    /// Name printed in `/proc/asound/card0/pcm0{p,c}/subN/status`.
    pub const fn name(state: u32) -> &'static str {
        match state {
            OPEN => "OPEN",
            SETUP => "SETUP",
            PREPARED => "PREPARED",
            RUNNING => "RUNNING",
            XRUN => "XRUN",
            DRAINING => "DRAINING",
            PAUSED => "PAUSED",
            SUSPENDED => "SUSPENDED",
            DISCONNECTED => "DISCONNECTED",
            _ => "UNKNOWN",
        }
    }
}

/// Linux `SNDRV_PCM_TSTAMP_TYPE_*` constants.
pub mod tstamp_type {
    pub const GETTIMEOFDAY: u32 = 0;
    pub const MONOTONIC: u32 = 1;
    pub const MONOTONIC_RAW: u32 = 2;
}

/// Result returned by the host callback helpers ([`SharedRing::render_playback_f32`],
/// [`SharedRing::render_playback_i16`], [`SharedRing::capture_f32`], [`SharedRing::capture_i16`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenderStatus {
    /// Keep invoking the host audio callback.
    Continue,
    /// Stop invoking the host audio callback (stream paused, drained, XRUN, or closed).
    Stop,
}

/// Computes Linux's ALSA ring pointer `boundary`: the largest power-of-two multiple of
/// `buffer_frames` that fits in `i64::MAX - buffer_frames`.
pub fn compute_boundary(buffer_frames: u64) -> u64 {
    let buf = buffer_frames.max(1);
    let limit = (i64::MAX as u64).saturating_sub(buf);
    let mut boundary = buf;
    while boundary <= limit / 2 {
        boundary *= 2;
    }
    boundary
}

/// Advances a circular ALSA frame pointer by `delta` modulo `boundary`.
#[inline]
pub fn add_ptr(ptr: u64, delta: u64, boundary: u64) -> u64 {
    if boundary == 0 {
        return 0;
    }
    let delta = delta % boundary;
    let sum = ptr.wrapping_add(delta);
    if sum >= boundary { sum - boundary } else { sum }
}

/// Rewinds a circular ALSA frame pointer by `delta` modulo `boundary`.
#[inline]
pub fn sub_ptr(ptr: u64, delta: u64, boundary: u64) -> u64 {
    if boundary == 0 {
        return 0;
    }
    let delta = delta % boundary;
    if ptr >= delta {
        ptr - delta
    } else {
        ptr + (boundary - delta)
    }
}

/// Computes unconsumed buffered playback frames (`0..=buffer_frames`, or `0` when `hw_ptr` has
/// overtaken `appl_ptr` during an underrun / freewheeling).
#[inline]
pub fn buffered_frames(appl_ptr: u64, hw_ptr: u64, buffer_frames: u64, boundary: u64) -> u64 {
    if boundary == 0 {
        return 0;
    }
    let diff = if appl_ptr >= hw_ptr {
        appl_ptr - hw_ptr
    } else {
        appl_ptr + (boundary - hw_ptr)
    };
    if diff <= buffer_frames { diff } else { 0 }
}

/// Computes available free space in playback frames (`snd_pcm_playback_avail`).
///
/// Normally in `0..=buffer_frames`; exceeds `buffer_frames` when `hw_ptr` advances past `appl_ptr`
/// in freewheeling mode.
#[inline]
pub fn avail_frames(appl_ptr: u64, hw_ptr: u64, buffer_frames: u64, boundary: u64) -> u64 {
    if boundary == 0 {
        return 0;
    }
    let mut avail = hw_ptr as i128 + buffer_frames as i128 - appl_ptr as i128;
    let b = boundary as i128;
    if avail < 0 {
        avail += b;
    } else if avail >= b {
        avail -= b;
    }
    avail.max(0) as u64
}

/// Computes captured frames waiting to be read (`snd_pcm_capture_avail`: `hw_ptr - appl_ptr`
/// modulo `boundary`).
///
/// Normally in `0..=buffer_frames`; exceeds `buffer_frames` when a freewheeling capture stream
/// (`stop_threshold >= boundary`) overwrote frames the guest had not read yet.
#[inline]
pub fn capture_avail_frames(appl_ptr: u64, hw_ptr: u64, boundary: u64) -> u64 {
    if boundary == 0 {
        return 0;
    }
    if hw_ptr >= appl_ptr {
        hw_ptr - appl_ptr
    } else {
        hw_ptr + (boundary - appl_ptr)
    }
}

/// Atomic state shared between a kernel PCM substream and the host audio callback thread.
pub struct RingState {
    pub appl_ptr: AtomicU64,
    pub hw_ptr: AtomicU64,
    pub tstamp_sec: AtomicI64,
    pub tstamp_nsec: AtomicI64,
    pub trigger_sec: AtomicI64,
    pub trigger_nsec: AtomicI64,
    pub state: AtomicU32,
    pub stop_threshold: AtomicU64,
    pub avail_min: AtomicU64,
    pub silence_threshold: AtomicU64,
    pub silence_size: AtomicU64,
    pub boundary: AtomicU64,
    pub delay_frames: AtomicU32,
    pub tstamp_type: AtomicU32,
    pub avail_max: AtomicU64,
    pub master_gain: Arc<AtomicU32>,
    wake_fd: OwnedFd,
    pub wake_gen: AtomicU64,
}

impl RingState {
    fn new(params: &StreamParams, master_gain: Arc<AtomicU32>) -> Result<Self, Errno> {
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            let err = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(Errno::EMFILE.0);
            return Err(Errno(err));
        }
        let wake_fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let buffer_frames = params.buffer_frames as u64;
        let boundary = compute_boundary(buffer_frames);
        Ok(Self {
            appl_ptr: AtomicU64::new(0),
            hw_ptr: AtomicU64::new(0),
            tstamp_sec: AtomicI64::new(0),
            tstamp_nsec: AtomicI64::new(0),
            trigger_sec: AtomicI64::new(0),
            trigger_nsec: AtomicI64::new(0),
            state: AtomicU32::new(pcm_state::SETUP),
            stop_threshold: AtomicU64::new(buffer_frames),
            avail_min: AtomicU64::new(params.period_frames.max(1) as u64),
            silence_threshold: AtomicU64::new(0),
            silence_size: AtomicU64::new(0),
            boundary: AtomicU64::new(boundary),
            delay_frames: AtomicU32::new(0),
            tstamp_type: AtomicU32::new(tstamp_type::GETTIMEOFDAY),
            avail_max: AtomicU64::new(0),
            master_gain,
            wake_fd,
            wake_gen: AtomicU64::new(0),
        })
    }

    /// Raw host `eventfd` signaled on period completion, `avail >= avail_min`, drain, or XRUN.
    pub fn wake_raw_fd(&self) -> RawFd {
        self.wake_fd.as_raw_fd()
    }

    /// Lock-free, RT-safe wakeup signal to kernel `poll`/`epoll`/blocking write/drain waiters.
    pub fn signal_wake(&self) {
        self.wake_gen.fetch_add(1, Ordering::Release);
        let one = 1u64.to_ne_bytes();
        // Non-blocking eventfd write; EAGAIN means counter is already saturated and readable.
        unsafe {
            let _ = libc::write(
                self.wake_fd.as_raw_fd(),
                one.as_ptr().cast(),
                std::mem::size_of::<u64>(),
            );
        }
    }

    /// Drains any pending count from the non-blocking wakeup `eventfd`.
    pub fn drain_wake(&self) {
        let mut buf = [0u8; 8];
        unsafe {
            let _ = libc::read(
                self.wake_fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                std::mem::size_of::<u64>(),
            );
        }
    }

    /// Current linear master gain (`0.0..=1.0`), derived atomically from Master volume and mute.
    #[inline]
    pub fn master_gain_f32(&self) -> f32 {
        f32::from_bits(self.master_gain.load(Ordering::Relaxed))
    }

    /// Samples the host clock matching the configured `tstamp_type`.
    pub fn now_tstamp(&self) -> (i64, i64) {
        let clock = match self.tstamp_type.load(Ordering::Relaxed) {
            tstamp_type::MONOTONIC => libc::CLOCK_MONOTONIC,
            tstamp_type::MONOTONIC_RAW => libc::CLOCK_MONOTONIC_RAW,
            _ => libc::CLOCK_REALTIME,
        };
        appine_hal::clock_gettime(clock).unwrap_or((0, 0))
    }

    /// Updates `tstamp_sec`/`tstamp_nsec` with the current timestamp.
    pub fn update_tstamp(&self) {
        let (sec, nsec) = self.now_tstamp();
        self.tstamp_sec.store(sec, Ordering::Relaxed);
        self.tstamp_nsec.store(nsec, Ordering::Release);
    }

    /// Records the trigger timestamp (called on `START`, `PAUSE`, `DROP`, `XRUN`).
    pub fn record_trigger_tstamp(&self) {
        let (sec, nsec) = self.now_tstamp();
        self.trigger_sec.store(sec, Ordering::Relaxed);
        self.trigger_nsec.store(nsec, Ordering::Release);
    }

    /// Transitions `RUNNING` -> `XRUN` and records the trigger timestamp when the transition wins.
    pub(crate) fn enter_xrun(&self) {
        if self
            .state
            .compare_exchange(
                pcm_state::RUNNING,
                pcm_state::XRUN,
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            self.record_trigger_tstamp();
        }
    }

    /// Marks the stream disconnected from the host audio route and wakes any waiters.
    pub fn mark_disconnected(&self) {
        self.state.store(pcm_state::DISCONNECTED, Ordering::Release);
        self.update_tstamp();
        self.signal_wake();
    }
}

/// Page-aligned shared PCM ring buffer mapped into guest memory and read lock-free by the host
/// audio callback.
///
/// The host backing stays alive behind an `Arc<SharedRing>` until both the substream and every
/// guest VMA (including across `fork`, `close`, and `HW_FREE`) drop it. All host reads and writes
/// to the PCM bytes use atomic byte loads/stores to avoid Rust aliasing UB while the guest MMU
/// concurrently accesses the same pages.
pub struct SharedRing {
    base: NonNull<u8>,
    mapped_len: usize,
    buffer_bytes: usize,
    fd: Option<std::os::fd::OwnedFd>,
    params: StreamParams,
    state: RingState,
}

// Safety: `base` points to a dedicated host mmap owned exclusively by `SharedRing` until
// drop; all accesses to its contents use relaxed atomic byte loads/stores.
unsafe impl Send for SharedRing {}
unsafe impl Sync for SharedRing {}

// Safety: `base` is host-page-aligned (thus always 4 KiB guest-page-aligned), readable and
// writable for `mapped_len` bytes until the final `Arc<SharedRing>` drops, and host code never
// forms `&[u8]`/`&mut [u8]` references into the mapped bytes.
unsafe impl crate::gpu::Mapping for SharedRing {
    fn base(&self) -> NonNull<u8> {
        self.base
    }

    fn size(&self) -> usize {
        self.mapped_len
    }

    fn backing_fd(&self) -> Option<(RawFd, u64)> {
        self.fd.as_ref().map(|f| (f.as_raw_fd(), 0))
    }
}

/// Linux 6.3 `MFD_NOEXEC_SEAL` (`include/uapi/linux/memfd.h`); kept local so bionic API 30 builds
/// without depending on libc header versions.
const MFD_NOEXEC_SEAL: libc::c_uint = 0x0008;

/// Creates a host-page-aligned `memfd` sealed against size and seal changes and maps it
/// `MAP_SHARED`, so native helper processes can map the ring zero-copy without being able to
/// truncate it and fault the host audio callback.
fn create_sealed_ring_memfd(mapped_len: usize) -> Option<(NonNull<u8>, OwnedFd)> {
    let len_off = libc::off_t::try_from(mapped_len).ok()?;
    let mut raw_fd = unsafe {
        libc::memfd_create(
            c"appine-alsa-ring".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL,
        )
    };
    if raw_fd < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL) {
        raw_fd = unsafe {
            libc::memfd_create(
                c"appine-alsa-ring".as_ptr(),
                libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
            )
        };
    }
    if raw_fd < 0 {
        return None;
    }
    // SAFETY: `raw_fd` was just created by `memfd_create` and has no other owner.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    loop {
        if unsafe { libc::ftruncate(owned.as_raw_fd(), len_off) } == 0 {
            break;
        }
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return None;
        }
    }
    let seals = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    let _ = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_ADD_SEALS, seals) };
    let current = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_GET_SEALS) };
    if current < 0 || (current & seals) != seals {
        return None;
    }
    let raw = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            mapped_len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            owned.as_raw_fd(),
            0,
        )
    };
    if raw == libc::MAP_FAILED {
        return None;
    }
    let nn = NonNull::new(raw.cast::<u8>())?;
    Some((nn, owned))
}

impl Drop for SharedRing {
    fn drop(&mut self) {
        // SAFETY: `self.base` was mapped for `self.mapped_len` bytes, and Drop only runs once
        // the final `Arc<SharedRing>` (including all guest VMAs and the host audio backend) has
        // been dropped.
        unsafe { appine_hal::unmap(self.base, self.mapped_len) };
    }
}

impl SharedRing {
    /// Allocates a page-aligned shared ring buffer for `params`.
    pub fn new(params: StreamParams, master_gain: Arc<AtomicU32>) -> Result<Arc<Self>, Errno> {
        let buffer_bytes = params.buffer_bytes().ok_or(Errno::ENOMEM)?;
        if buffer_bytes == 0 {
            return Err(Errno::EINVAL);
        }
        let page = appine_hal::page_size().max(4096);
        let mapped_len = buffer_bytes
            .checked_next_multiple_of(page)
            .ok_or(Errno::ENOMEM)?;
        // Prefer a sealed memfd MAP_SHARED backing so native helper processes can map the exact
        // same audio ring buffer zero-copy; fall back to anonymous mapping if memfd is unavailable.
        let (base, fd) = match create_sealed_ring_memfd(mapped_len) {
            Some((nn, owned)) => (nn, Some(owned)),
            None => (
                appine_hal::map_anonymous(mapped_len, true).map_err(Errno)?,
                None,
            ),
        };
        let state = match RingState::new(&params, master_gain) {
            Ok(s) => s,
            Err(e) => {
                // SAFETY: `base` was just mapped above and never exposed.
                unsafe { appine_hal::unmap(base, mapped_len) };
                return Err(e);
            }
        };
        let ring = Arc::new(Self {
            base,
            mapped_len,
            buffer_bytes,
            fd,
            params,
            state,
        });
        if params.format.silence_byte() != 0 {
            ring.zero_frames(0, params.buffer_frames as u64);
        }
        Ok(ring)
    }

    pub fn params(&self) -> &StreamParams {
        &self.params
    }

    pub fn state(&self) -> &RingState {
        &self.state
    }

    pub fn buffer_frames(&self) -> u32 {
        self.params.buffer_frames
    }

    pub fn buffer_bytes(&self) -> usize {
        self.buffer_bytes
    }

    pub fn mapped_len(&self) -> usize {
        self.mapped_len
    }

    pub fn frame_bytes(&self) -> usize {
        self.params.frame_bytes()
    }

    #[inline]
    fn byte_ptr(&self, offset: usize) -> *const AtomicU8 {
        debug_assert!(offset < self.mapped_len);
        unsafe { self.base.as_ptr().add(offset).cast::<AtomicU8>() }
    }

    #[inline]
    fn load_byte(&self, offset: usize) -> u8 {
        unsafe { (*self.byte_ptr(offset)).load(Ordering::Relaxed) }
    }

    #[inline]
    fn store_byte(&self, offset: usize, val: u8) {
        unsafe { (*self.byte_ptr(offset)).store(val, Ordering::Relaxed) }
    }

    /// Computes `(first_off, first_bytes, rem_bytes)` for a circular ring transfer of up to
    /// `buffer_frames` frames starting at `start_frame`.
    fn ring_spans(&self, start_frame: u64, byte_len: usize) -> Option<(usize, usize, usize)> {
        let fb = self.frame_bytes();
        let buf_frames = self.params.buffer_frames as usize;
        if fb == 0 || buf_frames == 0 || byte_len < fb {
            return None;
        }
        let frames = (byte_len / fb).min(buf_frames);
        let start = (start_frame % buf_frames as u64) as usize;
        let first_frames = frames.min(buf_frames - start);
        let first_bytes = first_frames * fb;
        let rem_bytes = frames * fb - first_bytes;
        Some((start * fb, first_bytes, rem_bytes))
    }

    /// Copies `src` (whose length must be a multiple of `frame_bytes`) into the ring starting at
    /// `start_frame` (wrapping modulo `buffer_frames`).
    pub fn write_frames(&self, start_frame: u64, src: &[u8]) {
        let Some((first_off, first_bytes, rem_bytes)) = self.ring_spans(start_frame, src.len())
        else {
            return;
        };
        for (i, &b) in src[..first_bytes].iter().enumerate() {
            self.store_byte(first_off + i, b);
        }
        for (i, &b) in src[first_bytes..first_bytes + rem_bytes].iter().enumerate() {
            self.store_byte(i, b);
        }
    }

    /// Copies `dst.len()` bytes (a multiple of `frame_bytes`) out of the ring starting at
    /// `start_frame` (wrapping modulo `buffer_frames`); the capture counterpart of
    /// [`Self::write_frames`].
    pub fn read_frames(&self, start_frame: u64, dst: &mut [u8]) {
        let Some((first_off, first_bytes, rem_bytes)) = self.ring_spans(start_frame, dst.len())
        else {
            return;
        };
        for (i, b) in dst[..first_bytes].iter_mut().enumerate() {
            *b = self.load_byte(first_off + i);
        }
        for (i, b) in dst[first_bytes..first_bytes + rem_bytes]
            .iter_mut()
            .enumerate()
        {
            *b = self.load_byte(i);
        }
    }

    /// Fills `count` frames starting at `start_frame` with format-appropriate silence.
    pub fn zero_frames(&self, start_frame: u64, count: u64) {
        let fb = self.frame_bytes();
        let buf_frames = self.params.buffer_frames as u64;
        if fb == 0 || buf_frames == 0 || count == 0 {
            return;
        }
        let silence = self.params.format.silence_byte();
        let count = count.min(buf_frames) as usize;
        let start = (start_frame % buf_frames) as usize;
        let first = count.min(buf_frames as usize - start);
        let first_off = start * fb;
        for i in 0..first * fb {
            self.store_byte(first_off + i, silence);
        }
        let rem = count - first;
        for i in 0..rem * fb {
            self.store_byte(i, silence);
        }
    }

    /// Current available free frames for the guest to write.
    pub fn playback_avail(&self) -> u64 {
        let boundary = self.state.boundary.load(Ordering::Relaxed);
        let appl = self.state.appl_ptr.load(Ordering::Acquire);
        let hw = self.state.hw_ptr.load(Ordering::Acquire);
        avail_frames(appl, hw, self.params.buffer_frames as u64, boundary)
    }

    /// Current unconsumed buffered frames waiting in the ring.
    pub fn playback_buffered(&self) -> u64 {
        let boundary = self.state.boundary.load(Ordering::Relaxed);
        let appl = self.state.appl_ptr.load(Ordering::Acquire);
        let hw = self.state.hw_ptr.load(Ordering::Acquire);
        buffered_frames(appl, hw, self.params.buffer_frames as u64, boundary)
    }

    fn running_extra_delay(&self) -> i64 {
        if self.state.state.load(Ordering::Acquire) == pcm_state::RUNNING {
            self.state.delay_frames.load(Ordering::Relaxed) as i64
        } else {
            0
        }
    }

    /// Current playback delay in frames (buffered ring frames plus extra host pipeline latency).
    pub fn playback_delay(&self) -> i64 {
        let boundary = self.state.boundary.load(Ordering::Relaxed);
        let buf = self.params.buffer_frames as u64;
        let appl = self.state.appl_ptr.load(Ordering::Acquire);
        let hw = self.state.hw_ptr.load(Ordering::Acquire);
        let avail = avail_frames(appl, hw, buf, boundary);
        (buf as i64 - avail as i64) + self.running_extra_delay()
    }

    /// Captured frames waiting for the guest to read.
    pub fn capture_avail(&self) -> u64 {
        let boundary = self.state.boundary.load(Ordering::Relaxed);
        let appl = self.state.appl_ptr.load(Ordering::Acquire);
        let hw = self.state.hw_ptr.load(Ordering::Acquire);
        capture_avail_frames(appl, hw, boundary)
    }

    /// Current capture delay in frames (unread ring frames plus extra host pipeline latency,
    /// Linux `snd_pcm_delay` for capture).
    pub fn capture_delay(&self) -> i64 {
        self.capture_avail().min(i64::MAX as u64) as i64 + self.running_extra_delay()
    }

    /// ALSA `avail` for this ring's direction: free frames for playback, unread frames for capture.
    pub fn avail(&self) -> u64 {
        match self.params.direction {
            Direction::Playback => self.playback_avail(),
            Direction::Capture => self.capture_avail(),
        }
    }

    /// ALSA `delay` for this ring's direction.
    pub fn delay(&self) -> i64 {
        match self.params.direction {
            Direction::Playback => self.playback_delay(),
            Direction::Capture => self.capture_delay(),
        }
    }

    /// Frames `REWIND` may move `appl_ptr` back (ALSA `hw_avail`): unplayed frames for playback,
    /// already-read frames still in the ring for capture.
    pub fn rewindable(&self) -> u64 {
        match self.params.direction {
            Direction::Playback => self.playback_buffered(),
            Direction::Capture => {
                let buf = self.params.buffer_frames as u64;
                buf - self.capture_avail().min(buf)
            }
        }
    }

    /// Frames `FORWARD` may move `appl_ptr` ahead (ALSA `avail`).
    pub fn forwardable(&self) -> u64 {
        self.avail()
    }

    #[inline]
    fn read_sample_f32(&self, byte_off: usize) -> f32 {
        match self.params.format {
            SampleFormat::U8 => {
                let b = self.load_byte(byte_off);
                ((b as i32 - 128) as f32) * (1.0 / 128.0)
            }
            SampleFormat::S16Le => {
                let raw =
                    i16::from_le_bytes([self.load_byte(byte_off), self.load_byte(byte_off + 1)]);
                (raw as f32) * (1.0 / 32768.0)
            }
            SampleFormat::S24Le => {
                let raw = i32::from_le_bytes([
                    self.load_byte(byte_off),
                    self.load_byte(byte_off + 1),
                    self.load_byte(byte_off + 2),
                    self.load_byte(byte_off + 3),
                ]);
                let s = (raw << 8) >> 8;
                (s as f32) * (1.0 / 8388608.0)
            }
            SampleFormat::S24_3Le => {
                let b0 = self.load_byte(byte_off) as u32;
                let b1 = self.load_byte(byte_off + 1) as u32;
                let b2 = self.load_byte(byte_off + 2) as u32;
                let s = (((b0 | (b1 << 8) | (b2 << 16)) as i32) << 8) >> 8;
                (s as f32) * (1.0 / 8388608.0)
            }
            SampleFormat::S32Le => {
                let raw = i32::from_le_bytes([
                    self.load_byte(byte_off),
                    self.load_byte(byte_off + 1),
                    self.load_byte(byte_off + 2),
                    self.load_byte(byte_off + 3),
                ]);
                (raw as f32) * (1.0 / 2147483648.0)
            }
            SampleFormat::FloatLe => {
                let v = f32::from_le_bytes([
                    self.load_byte(byte_off),
                    self.load_byte(byte_off + 1),
                    self.load_byte(byte_off + 2),
                    self.load_byte(byte_off + 3),
                ]);
                if v.is_finite() { v } else { 0.0 }
            }
        }
    }

    /// Lock-free real-time playback consumer rendering interleaved `f32` samples (`[-1.0, 1.0]`).
    ///
    /// Performs zero heap allocations, zero mutex locks, and zero blocking syscalls. Used by both
    /// the Android AAudio RT callback and the deterministic `MockAudioBackend` in tests.
    pub fn render_playback_f32(&self, out: &mut [f32], extra_delay_frames: u32) -> RenderStatus {
        let channels = self.params.channels as usize;
        if channels == 0 || out.len() < channels {
            return RenderStatus::Continue;
        }
        let bps = self.params.format.bytes_per_sample();
        self.render_playback_inner(
            out,
            channels,
            extra_delay_frames,
            |dst, ring_frame, gain| {
                let frame_off = ring_frame * (bps * channels);
                for (ch, slot) in dst.iter_mut().enumerate() {
                    *slot = (self.read_sample_f32(frame_off + ch * bps) * gain).clamp(-1.0, 1.0);
                }
            },
        )
    }

    /// Lock-free real-time playback consumer rendering interleaved `i16` samples (fallback when a
    /// host device rejects `AAUDIO_FORMAT_PCM_FLOAT`).
    pub fn render_playback_i16(&self, out: &mut [i16], extra_delay_frames: u32) -> RenderStatus {
        let channels = self.params.channels as usize;
        if channels == 0 || out.len() < channels {
            return RenderStatus::Continue;
        }
        let bps = self.params.format.bytes_per_sample();
        self.render_playback_inner(
            out,
            channels,
            extra_delay_frames,
            |dst, ring_frame, gain| {
                let frame_off = ring_frame * (bps * channels);
                for (ch, slot) in dst.iter_mut().enumerate() {
                    let s = (self.read_sample_f32(frame_off + ch * bps) * gain).clamp(-1.0, 1.0);
                    *slot = (s * 32767.0).round().clamp(-32768.0, 32767.0) as i16;
                }
            },
        )
    }

    #[inline]
    fn render_playback_inner<T: Copy + Default>(
        &self,
        out: &mut [T],
        channels: usize,
        extra_delay_frames: u32,
        mut write_frame: impl FnMut(&mut [T], usize, f32),
    ) -> RenderStatus {
        let num_frames = out.len() / channels;
        let state = self.state.state.load(Ordering::Acquire);
        if state != pcm_state::RUNNING && state != pcm_state::DRAINING {
            out[..num_frames * channels].fill(T::default());
            return RenderStatus::Stop;
        }

        let boundary = self.state.boundary.load(Ordering::Relaxed);
        let buf_frames = self.params.buffer_frames as u64;
        let appl = self.state.appl_ptr.load(Ordering::Acquire);
        let hw = self.state.hw_ptr.load(Ordering::Acquire);
        let avail_to_read = buffered_frames(appl, hw, buf_frames, boundary);
        let to_play = (num_frames as u64).min(avail_to_read) as usize;
        let gain = self.state.master_gain_f32();

        let mut ring_frame = (hw % buf_frames) as usize;
        let buf_len = buf_frames as usize;
        for i in 0..to_play {
            let base = i * channels;
            write_frame(&mut out[base..base + channels], ring_frame, gain);
            ring_frame += 1;
            if ring_frame == buf_len {
                ring_frame = 0;
            }
        }
        if to_play < num_frames {
            out[to_play * channels..num_frames * channels].fill(T::default());
        }

        // Honor ALSA silence_threshold / silence_size by zeroing consumed ring slots.
        let silence_size = self.state.silence_size.load(Ordering::Relaxed);
        if silence_size >= boundary && to_play > 0 {
            self.zero_frames(hw, to_play as u64);
        }

        let stop_threshold = self.state.stop_threshold.load(Ordering::Relaxed);
        let new_hw = if state == pcm_state::DRAINING
            || (to_play < num_frames && stop_threshold < boundary)
        {
            add_ptr(hw, to_play as u64, boundary)
        } else {
            add_ptr(hw, num_frames as u64, boundary)
        };
        let post_avail = avail_frames(appl, new_hw, buf_frames, boundary);
        let drain_done = state == pcm_state::DRAINING && (to_play as u64) == avail_to_read;
        let xrun = state != pcm_state::DRAINING
            && post_avail >= stop_threshold
            && if to_play < num_frames {
                stop_threshold < boundary
            } else {
                stop_threshold < buf_frames
            };
        let stop = drain_done || xrun;

        // Handle finite silence_threshold / silence_size (fill ahead of appl_ptr when low,
        // before publishing `new_hw` so the guest cannot overwrite the same slots concurrently).
        if silence_size > 0 && silence_size < boundary && !stop {
            let silence_threshold = self.state.silence_threshold.load(Ordering::Relaxed);
            let rem_buffered = buffered_frames(appl, new_hw, buf_frames, boundary);
            if silence_threshold > 0 && rem_buffered < silence_threshold {
                let free = post_avail.min(buf_frames);
                let to_zero = silence_size.min(free);
                if to_zero > 0 {
                    self.zero_frames(appl, to_zero);
                }
            }
        }

        self.state.hw_ptr.store(new_hw, Ordering::Release);
        if drain_done {
            let _ = self.state.state.compare_exchange(
                pcm_state::DRAINING,
                pcm_state::SETUP,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        } else if xrun {
            self.state.enter_xrun();
        }
        self.finish_hw_update(hw, new_hw, post_avail, extra_delay_frames, stop);

        if stop {
            RenderStatus::Stop
        } else {
            RenderStatus::Continue
        }
    }

    /// Updates delay, timestamp, `avail_max`, and wakes waiters after `hw_ptr` advances.
    #[inline]
    fn finish_hw_update(
        &self,
        old_hw: u64,
        new_hw: u64,
        post_avail: u64,
        extra_delay_frames: u32,
        force_wake: bool,
    ) {
        self.state
            .delay_frames
            .store(extra_delay_frames, Ordering::Relaxed);
        self.state.update_tstamp();

        let prev_max = self.state.avail_max.load(Ordering::Relaxed);
        if post_avail > prev_max {
            self.state.avail_max.store(post_avail, Ordering::Relaxed);
        }

        let avail_min = self.state.avail_min.load(Ordering::Relaxed).max(1);
        let period = self.params.period_frames.max(1) as u64;
        let crossed_period = (old_hw / period) != (new_hw / period);
        if force_wake || post_avail >= avail_min || crossed_period {
            self.state.signal_wake();
        }
    }

    /// Stores one `f32` sample (`[-1.0, 1.0]`, clamped) at `byte_off` in the guest format; the
    /// inverse of [`Self::read_sample_f32`].
    #[inline]
    fn write_sample_f32(&self, byte_off: usize, v: f32) {
        let v = if v.is_finite() {
            v.clamp(-1.0, 1.0)
        } else {
            0.0
        };
        match self.params.format {
            SampleFormat::U8 => {
                let b = ((v * 128.0).round() as i32 + 128).clamp(0, 255) as u8;
                self.store_byte(byte_off, b);
            }
            SampleFormat::S16Le => {
                let raw = (v * 32768.0).round().clamp(-32768.0, 32767.0) as i16;
                for (i, b) in raw.to_le_bytes().into_iter().enumerate() {
                    self.store_byte(byte_off + i, b);
                }
            }
            SampleFormat::S24Le | SampleFormat::S24_3Le => {
                let raw = (v * 8388608.0).round().clamp(-8388608.0, 8388607.0) as i32;
                // S24_LE keeps the sign-extended upper byte of its 32-bit container.
                let n = self.params.format.bytes_per_sample();
                for (i, b) in raw.to_le_bytes().into_iter().take(n).enumerate() {
                    self.store_byte(byte_off + i, b);
                }
            }
            SampleFormat::S32Le => {
                let raw = (f64::from(v) * 2147483648.0)
                    .round()
                    .clamp(-2147483648.0, 2147483647.0) as i32;
                for (i, b) in raw.to_le_bytes().into_iter().enumerate() {
                    self.store_byte(byte_off + i, b);
                }
            }
            SampleFormat::FloatLe => {
                for (i, b) in v.to_le_bytes().into_iter().enumerate() {
                    self.store_byte(byte_off + i, b);
                }
            }
        }
    }

    /// Lock-free real-time capture producer storing interleaved host `f32` input samples
    /// (`[-1.0, 1.0]`) into the ring in the guest format.
    ///
    /// Same real-time rules as [`Self::render_playback_f32`]. Used by both the Android AAudio
    /// input callback and the deterministic `MockAudioBackend` in tests.
    pub fn capture_f32(&self, input: &[f32], extra_delay_frames: u32) -> RenderStatus {
        self.capture_samples(input, extra_delay_frames, |v| v)
    }

    /// Lock-free real-time capture producer for interleaved `i16` input (fallback when a host
    /// device rejects `AAUDIO_FORMAT_PCM_FLOAT`).
    pub fn capture_i16(&self, input: &[i16], extra_delay_frames: u32) -> RenderStatus {
        self.capture_samples(input, extra_delay_frames, |v| {
            f32::from(v) * (1.0 / 32768.0)
        })
    }

    /// Stores interleaved host input frames at `hw_ptr` and advances it, following Linux's capture
    /// rules: an overrun (`avail >= stop_threshold`) enters `XRUN` and stops the callback.
    ///
    /// Without freewheeling the producer never overwrites frames the guest has not read: frames
    /// that do not fit are dropped and the stream overruns. When freewheeling
    /// (`stop_threshold >= boundary`, PulseAudio/PipeWire), `hw_ptr` always advances by the whole
    /// callback and the oldest unread frames are overwritten, as on Linux hardware.
    #[inline]
    fn capture_samples<T: Copy>(
        &self,
        input: &[T],
        extra_delay_frames: u32,
        to_f32: impl Fn(T) -> f32,
    ) -> RenderStatus {
        let channels = self.params.channels as usize;
        if channels == 0 || input.len() < channels {
            return RenderStatus::Continue;
        }
        if self.state.state.load(Ordering::Acquire) != pcm_state::RUNNING {
            return RenderStatus::Stop;
        }
        let boundary = self.state.boundary.load(Ordering::Relaxed);
        let buf_frames = self.params.buffer_frames as u64;
        if boundary == 0 || buf_frames == 0 {
            return RenderStatus::Continue;
        }
        let appl = self.state.appl_ptr.load(Ordering::Acquire);
        let hw = self.state.hw_ptr.load(Ordering::Acquire);
        let stop_threshold = self.state.stop_threshold.load(Ordering::Relaxed);
        let freewheel = stop_threshold >= boundary;
        let n = (input.len() / channels) as u64;

        // (frames of this callback skipped before storing, frames stored, hw_ptr advance)
        let (skip, store, advance) = if freewheel {
            let store = n.min(buf_frames);
            (n - store, store, n)
        } else {
            let unread = capture_avail_frames(appl, hw, boundary).min(buf_frames);
            let store = n.min(buf_frames - unread);
            (0, store, store)
        };
        let bps = self.params.format.bytes_per_sample();
        let buf_len = buf_frames as usize;
        let mut ring_frame = (add_ptr(hw, skip, boundary) % buf_frames) as usize;
        for i in 0..store as usize {
            let frame = skip as usize + i;
            let frame_off = ring_frame * (bps * channels);
            for (ch, &v) in input[frame * channels..(frame + 1) * channels]
                .iter()
                .enumerate()
            {
                self.write_sample_f32(frame_off + ch * bps, to_f32(v));
            }
            ring_frame += 1;
            if ring_frame == buf_len {
                ring_frame = 0;
            }
        }

        let new_hw = add_ptr(hw, advance, boundary);
        self.state.hw_ptr.store(new_hw, Ordering::Release);

        let post_avail = capture_avail_frames(appl, new_hw, boundary);
        let xrun = !freewheel && (store < n || post_avail >= stop_threshold);
        if xrun {
            self.state.enter_xrun();
        }
        self.finish_hw_update(hw, new_hw, post_avail, extra_delay_frames, xrun);

        if xrun {
            RenderStatus::Stop
        } else {
            RenderStatus::Continue
        }
    }
}

/// Host audio backend trait implemented by Android's AAudio backend and test mocks.
///
/// Every method runs outside the Big Kernel Lock.
pub trait AudioBackend: Send + Sync {
    /// Opens a playback stream bound to `ring` with `params`.
    fn open_playback(
        &self,
        params: &StreamParams,
        ring: Arc<SharedRing>,
    ) -> Result<Arc<dyn AudioStream>, Errno>;

    /// Checks, when a guest opens `/dev/snd/pcmC0D0c`, that the host lets it record: `EACCES`
    /// when the user has not allowed recording (Android's `RECORD_AUDIO`). Backends without
    /// capture keep this default, so the open fails with `ENODEV`.
    fn capture_access(&self) -> Result<(), Errno> {
        Err(Errno::ENODEV)
    }

    /// Opens a capture stream filling `ring` with `params` (`params.direction` is
    /// [`Direction::Capture`]).
    fn open_capture(
        &self,
        params: &StreamParams,
        ring: Arc<SharedRing>,
    ) -> Result<Arc<dyn AudioStream>, Errno> {
        let _ = (params, ring);
        Err(Errno::ENODEV)
    }

    /// Immediately closes all active host streams during machine teardown.
    fn shutdown(&self);
}

/// Active host audio stream handle. All methods run outside the Big Kernel Lock.
pub trait AudioStream: Send + Sync {
    /// Starts (or resumes from stopped/prepared) the host audio stream.
    fn start(&self) -> Result<(), Errno>;
    /// Immediately stops the host audio stream (ALSA `DROP`).
    fn stop(&self);
    /// Pauses (`paused == true`) or unpauses (`paused == false`) the stream without flushing
    /// pointers.
    fn pause(&self, paused: bool) -> Result<(), Errno>;
    /// Idempotent teardown, releasing native resources and any reconnect work.
    fn close(&self);
}

// ---- Kernel-internal card state (mixer, substream slots, control event queues) ----

/// A control value-change event delivered to subscribed `/dev/snd/controlC0` descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CtlEvent {
    pub numid: u32,
    pub iface: u32,
    pub device: u32,
    pub subdevice: u32,
    pub name: &'static [u8],
    pub index: u32,
}

/// Per-open-control-file event queue shared with [`AudioCard`] for broadcast notifications.
pub(crate) struct ControlEvents {
    inner: Mutex<ControlEventsInner>,
}

struct ControlEventsInner {
    subscribed: bool,
    queue: VecDeque<CtlEvent>,
    generation: u64,
}

impl ControlEvents {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(ControlEventsInner {
                subscribed: false,
                queue: VecDeque::new(),
                generation: 0,
            }),
        })
    }

    pub(crate) fn wake_object(&self) -> wake::Object {
        wake::of_value(self)
    }

    pub(crate) fn is_subscribed(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .subscribed
    }

    pub(crate) fn set_subscribed(&self, subscribed: bool) {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.subscribed = subscribed;
        if !subscribed {
            g.queue.clear();
        }
    }

    pub(crate) fn has_events(&self) -> bool {
        !self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .queue
            .is_empty()
    }

    pub(crate) fn generation(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .generation
    }

    pub(crate) fn pop(&self) -> Option<CtlEvent> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .queue
            .pop_front()
    }

    fn push(&self, ev: CtlEvent) -> bool {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !g.subscribed {
            return false;
        }
        if g.queue.len() >= MAX_CTL_EVENTS {
            g.queue.pop_front();
        }
        g.queue.push_back(ev);
        g.generation = g.generation.wrapping_add(1);
        true
    }
}

/// Snapshot metadata stored per occupied substream slot for `/proc/asound` and `PCM_INFO`.
#[derive(Clone)]
pub(crate) struct SubstreamSlot {
    pub owner_pid: Tid,
    pub access: u32,
    pub ring: Option<Arc<SharedRing>>,
    pub start_threshold: u64,
    pub tstamp_mode: u32,
    pub period_step: u32,
}

/// Card 0 (`Appine Virtual Audio`) shared state owned by `Kernel::audio`.
pub(crate) struct AudioCard {
    backend: Arc<dyn AudioBackend>,
    master_volume: AtomicU32,
    master_switch: AtomicBool,
    master_gain: Arc<AtomicU32>,
    /// Substream slots of `pcmC0D0p` and `pcmC0D0c`, indexed by [`Direction::index`].
    substreams: [Mutex<Box<[Option<SubstreamSlot>]>>; 2],
    ctl_listeners: Mutex<Vec<Weak<ControlEvents>>>,
}

impl AudioCard {
    pub(crate) fn new(backend: Arc<dyn AudioBackend>) -> Arc<Self> {
        Arc::new(Self {
            backend,
            master_volume: AtomicU32::new(100),
            master_switch: AtomicBool::new(true),
            master_gain: Arc::new(AtomicU32::new(1.0f32.to_bits())),
            substreams: [Direction::Playback, Direction::Capture]
                .map(|d| Mutex::new(vec![None; d.max_substreams()].into_boxed_slice())),
            ctl_listeners: Mutex::new(Vec::new()),
        })
    }

    pub(crate) fn backend(&self) -> &Arc<dyn AudioBackend> {
        &self.backend
    }

    pub(crate) fn master_gain(&self) -> Arc<AtomicU32> {
        self.master_gain.clone()
    }

    /// Converts Master volume (`0..=100`, mapped linearly across `-60 dB..=0 dB` with mute at `0`)
    /// and mute switch into linear amplitude gain in `0.0..=1.0`.
    pub(crate) fn compute_gain(volume: u32, unmuted: bool) -> f32 {
        if !unmuted || volume == 0 {
            return 0.0;
        }
        if volume >= 100 {
            return 1.0;
        }
        let db = -60.0 + (volume as f64) * 0.6;
        10.0f64.powf(db / 20.0) as f32
    }

    pub(crate) fn volume(&self) -> u32 {
        self.master_volume.load(Ordering::Relaxed)
    }

    pub(crate) fn unmuted(&self) -> bool {
        self.master_switch.load(Ordering::Relaxed)
    }

    /// Sets Master volume (`0..=100`). Returns `true` if the value changed.
    pub(crate) fn set_volume(&self, volume: u32) -> bool {
        let clamped = volume.min(100);
        let prev = self.master_volume.swap(clamped, Ordering::AcqRel);
        let gain = Self::compute_gain(clamped, self.master_switch.load(Ordering::Acquire));
        self.master_gain.store(gain.to_bits(), Ordering::Release);
        prev != clamped
    }

    /// Sets Master switch (`true` = unmuted). Returns `true` if the value changed.
    pub(crate) fn set_unmuted(&self, unmuted: bool) -> bool {
        let prev = self.master_switch.swap(unmuted, Ordering::AcqRel);
        let gain = Self::compute_gain(self.master_volume.load(Ordering::Acquire), unmuted);
        self.master_gain.store(gain.to_bits(), Ordering::Release);
        prev != unmuted
    }

    pub(crate) fn register_ctl_listener(&self, events: &Arc<ControlEvents>) {
        let mut list = self
            .ctl_listeners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        list.retain(|w| w.strong_count() > 0);
        list.push(Arc::downgrade(events));
    }

    pub(crate) fn notify_ctl_event(&self, ev: CtlEvent) {
        let mut list = self
            .ctl_listeners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        list.retain(|w| {
            let Some(listener) = w.upgrade() else {
                return false;
            };
            if listener.push(ev) {
                request_wake_object(listener.wake_object());
            }
            true
        });
    }

    fn slots(
        &self,
        direction: Direction,
    ) -> std::sync::MutexGuard<'_, Box<[Option<SubstreamSlot>]>> {
        self.substreams[direction.index()]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Allocates a free substream slot of `direction` (`0..direction.max_substreams()`).
    pub(crate) fn alloc_substream(
        &self,
        direction: Direction,
        preferred: Option<usize>,
        owner_pid: Tid,
    ) -> Option<usize> {
        let mut slots = self.slots(direction);
        let empty = SubstreamSlot {
            owner_pid,
            access: 0,
            ring: None,
            start_threshold: 0,
            tstamp_mode: 0,
            period_step: 1,
        };
        if let Some(pref) = preferred
            && pref < slots.len()
            && slots[pref].is_none()
        {
            slots[pref] = Some(empty);
            return Some(pref);
        }
        for (i, slot) in slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(empty);
                return Some(i);
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn update_substream(
        &self,
        direction: Direction,
        index: usize,
        access: u32,
        ring: Option<Arc<SharedRing>>,
        start_threshold: u64,
        tstamp_mode: u32,
        period_step: u32,
    ) {
        let mut slots = self.slots(direction);
        if let Some(Some(slot)) = slots.get_mut(index) {
            slot.access = access;
            slot.ring = ring;
            slot.start_threshold = start_threshold;
            slot.tstamp_mode = tstamp_mode;
            slot.period_step = period_step;
        }
    }

    pub(crate) fn release_substream(&self, direction: Direction, index: usize) {
        if let Some(slot) = self.slots(direction).get_mut(index) {
            *slot = None;
        }
    }

    pub(crate) fn substream_snapshot(
        &self,
        direction: Direction,
        index: usize,
    ) -> Option<SubstreamSlot> {
        self.slots(direction).get(index).and_then(Clone::clone)
    }

    pub(crate) fn available_substreams(&self, direction: Direction) -> u32 {
        self.slots(direction).iter().filter(|s| s.is_none()).count() as u32
    }

    pub(crate) fn shutdown(&self) {
        self.backend.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gpu::Mapping;

    #[test]
    fn shared_ring_memfd_is_host_page_aligned_and_sealed() {
        let params = StreamParams {
            direction: Direction::Playback,
            format: SampleFormat::S16Le,
            channels: 2,
            rate: 48_000,
            period_frames: 256,
            buffer_frames: 512, // 2048 bytes -> rounded up to host page size
            latency: LatencyHint::Default,
        };
        let gain = Arc::new(AtomicU32::new(1.0f32.to_bits()));
        let ring = SharedRing::new(params, gain).expect("SharedRing::new");

        let host_page = appine_hal::page_size().max(4096);
        assert!(ring.mapped_len() >= host_page);
        assert_eq!(ring.mapped_len() % host_page, 0);
        assert_eq!(ring.size(), ring.mapped_len());

        let (fd, off) = ring.backing_fd().expect("sealed memfd backing");
        assert_eq!(off, 0);
        assert!(crate::gpu::valid_backing_fd(fd, off, ring.size()));

        let st = appine_hal::fstat(fd).expect("fstat ring memfd");
        assert_eq!(st.st_size as usize, ring.mapped_len());

        let expected = libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
        let seals = unsafe { libc::fcntl(fd, libc::F_GET_SEALS) };
        assert!(seals >= 0, "F_GET_SEALS failed");
        assert_eq!(seals & expected, expected);

        // Shrinking or growing the sealed ring memfd must fail with EPERM.
        let rc = unsafe { libc::ftruncate(fd, 0) };
        assert_eq!(rc, -1);
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EPERM)
        );
    }
}
