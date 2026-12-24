//! In-process Android NDK `libaaudio` playback and capture backend
//! (`AAUDIO_SHARING_MODE_SHARED`).
//!
//! Each open guest PCM substream binds its own shared AAudio stream: playback streams let
//! Android's AudioFlinger mix multiple guest processes natively, and capture streams
//! (`AAUDIO_DIRECTION_INPUT`, `VOICE_RECOGNITION` preset) each get the microphone. The real-time
//! data callback executes completely lock-free and allocation-free, while disconnect/route-change
//! recovery runs on a dedicated background worker thread obeying AAudio's threading contract.
//! Capture needs the app's `RECORD_AUDIO` runtime permission, checked when the guest opens
//! `/dev/snd/pcmC0D0c`.

use std::ffi::{CStr, c_char, c_void};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use appine_kernel::audio::{
    AudioBackend, AudioStream, Direction, LatencyHint, RenderStatus, SharedRing, StreamParams,
    pcm_state,
};
use appine_kernel::errno::Errno;
use jni::objects::{GlobalRef, JClass};
use jni::{JNIEnv, JavaVM};

// ---- NDK libaaudio FFI (API 26–30 compatible; minSdk = 30) ----

#[repr(C)]
struct AAudioStream {
    _private: [u8; 0],
}

#[repr(C)]
struct AAudioStreamBuilder {
    _private: [u8; 0],
}

type AAudioResult = i32;
type AAudioDirection = i32;
type AAudioFormat = i32;
type AAudioSharingMode = i32;
type AAudioPerformanceMode = i32;
type AAudioUsage = i32;
type AAudioContentType = i32;
type AAudioInputPreset = i32;
type AAudioDataCallbackResult = i32;

const AAUDIO_OK: AAudioResult = 0;
const AAUDIO_ERROR_DISCONNECTED: AAudioResult = -899;
const AAUDIO_ERROR_INVALID_FORMAT: AAudioResult = -890;

const AAUDIO_DIRECTION_OUTPUT: AAudioDirection = 0;
const AAUDIO_DIRECTION_INPUT: AAudioDirection = 1;
const AAUDIO_FORMAT_PCM_I16: AAudioFormat = 1;
const AAUDIO_FORMAT_PCM_FLOAT: AAudioFormat = 2;
const AAUDIO_SHARING_MODE_SHARED: AAudioSharingMode = 1;
const AAUDIO_PERFORMANCE_MODE_NONE: AAudioPerformanceMode = 10;
const AAUDIO_PERFORMANCE_MODE_LOW_LATENCY: AAudioPerformanceMode = 12;
const AAUDIO_USAGE_MEDIA: AAudioUsage = 1;
const AAUDIO_CONTENT_TYPE_MUSIC: AAudioContentType = 2;
/// Android's speech-recognition source: the CDD asks it to have flat frequency response and no
/// noise suppression or automatic gain by default, the closest to a plain microphone that Linux
/// programs (which do their own processing) expect; it is also AAudio's default input preset and
/// the lowest-latency one on many devices.
const AAUDIO_INPUT_PRESET_VOICE_RECOGNITION: AAudioInputPreset = 6;

const AAUDIO_CALLBACK_RESULT_CONTINUE: AAudioDataCallbackResult = 0;
const AAUDIO_CALLBACK_RESULT_STOP: AAudioDataCallbackResult = 1;

type AAudioDataCallback = unsafe extern "C" fn(
    stream: *mut AAudioStream,
    user_data: *mut c_void,
    audio_data: *mut c_void,
    num_frames: i32,
) -> AAudioDataCallbackResult;

type AAudioErrorCallback =
    unsafe extern "C" fn(stream: *mut AAudioStream, user_data: *mut c_void, error: AAudioResult);

unsafe extern "C" {
    fn AAudio_convertResultToText(return_code: AAudioResult) -> *const c_char;
    fn AAudio_createStreamBuilder(builder: *mut *mut AAudioStreamBuilder) -> AAudioResult;
    fn AAudioStreamBuilder_setDirection(
        builder: *mut AAudioStreamBuilder,
        direction: AAudioDirection,
    );
    fn AAudioStreamBuilder_setSharingMode(
        builder: *mut AAudioStreamBuilder,
        sharing_mode: AAudioSharingMode,
    );
    fn AAudioStreamBuilder_setUsage(builder: *mut AAudioStreamBuilder, usage: AAudioUsage);
    fn AAudioStreamBuilder_setContentType(
        builder: *mut AAudioStreamBuilder,
        content_type: AAudioContentType,
    );
    fn AAudioStreamBuilder_setInputPreset(
        builder: *mut AAudioStreamBuilder,
        input_preset: AAudioInputPreset,
    );
    fn AAudioStreamBuilder_setFormat(builder: *mut AAudioStreamBuilder, format: AAudioFormat);
    fn AAudioStreamBuilder_setSampleRate(builder: *mut AAudioStreamBuilder, sample_rate: i32);
    fn AAudioStreamBuilder_setChannelCount(builder: *mut AAudioStreamBuilder, channel_count: i32);
    fn AAudioStreamBuilder_setPerformanceMode(
        builder: *mut AAudioStreamBuilder,
        mode: AAudioPerformanceMode,
    );
    fn AAudioStreamBuilder_setDataCallback(
        builder: *mut AAudioStreamBuilder,
        callback: Option<AAudioDataCallback>,
        user_data: *mut c_void,
    );
    fn AAudioStreamBuilder_setErrorCallback(
        builder: *mut AAudioStreamBuilder,
        callback: Option<AAudioErrorCallback>,
        user_data: *mut c_void,
    );
    fn AAudioStreamBuilder_openStream(
        builder: *mut AAudioStreamBuilder,
        stream: *mut *mut AAudioStream,
    ) -> AAudioResult;
    fn AAudioStreamBuilder_delete(builder: *mut AAudioStreamBuilder) -> AAudioResult;

    fn AAudioStream_close(stream: *mut AAudioStream) -> AAudioResult;
    fn AAudioStream_requestStart(stream: *mut AAudioStream) -> AAudioResult;
    fn AAudioStream_requestPause(stream: *mut AAudioStream) -> AAudioResult;
    fn AAudioStream_requestStop(stream: *mut AAudioStream) -> AAudioResult;
    fn AAudioStream_getFormat(stream: *mut AAudioStream) -> AAudioFormat;
    fn AAudioStream_getFramesPerBurst(stream: *mut AAudioStream) -> i32;
    fn AAudioStream_getFramesWritten(stream: *mut AAudioStream) -> i64;
    fn AAudioStream_getFramesRead(stream: *mut AAudioStream) -> i64;
    fn AAudioStream_getTimestamp(
        stream: *mut AAudioStream,
        clockid: libc::clockid_t,
        frame_position: *mut i64,
        time_nanoseconds: *mut i64,
    ) -> AAudioResult;
}

fn result_text(code: AAudioResult) -> String {
    unsafe {
        let p = AAudio_convertResultToText(code);
        if p.is_null() {
            format!("{code}")
        } else {
            CStr::from_ptr(p).to_string_lossy().into_owned()
        }
    }
}

fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

// ---- RECORD_AUDIO permission (JNI -> MicrophonePermission.granted) ----

struct PermissionBridge {
    vm: JavaVM,
    class: GlobalRef,
}

impl PermissionBridge {
    fn log_failure_once(stage: &str) {
        static LOGGED: AtomicBool = AtomicBool::new(false);
        if !LOGGED.swap(true, Ordering::Relaxed) {
            eprintln!(
                "appine-audio: MicrophonePermission JNI bridge failed during {stage}; \
                 falling back to AAudio permission enforcement"
            );
        }
    }

    fn new(env: &mut JNIEnv<'_>) -> Option<Self> {
        let class = match env.find_class("io/github/mthli/appine/MicrophonePermission") {
            Ok(c) => c,
            Err(_) => {
                let _ = env.exception_clear();
                Self::log_failure_once("find_class");
                return None;
            }
        };
        let Ok(vm) = env.get_java_vm() else {
            Self::log_failure_once("get_java_vm");
            return None;
        };
        let class = match env.new_global_ref(class) {
            Ok(r) => r,
            Err(_) => {
                let _ = env.exception_clear();
                Self::log_failure_once("new_global_ref");
                return None;
            }
        };
        Some(Self { vm, class })
    }

    /// Whether this app holds `RECORD_AUDIO` right now, checked through
    /// `MicrophonePermission.granted()` (`Context.checkSelfPermission`), so it sees `pm grant`
    /// and Settings changes at once on every supported Android version (API 30+). `None` only on
    /// an unexpected JNI failure, in which case AAudio's own check decides when the stream opens.
    fn record_audio_granted(&self) -> Option<bool> {
        let Ok(mut env) = self.vm.attach_current_thread() else {
            Self::log_failure_once("attach_current_thread");
            return None;
        };
        let class: &JClass = self.class.as_obj().into();
        match env
            .call_static_method(class, "granted", "()Z", &[])
            .and_then(|v| v.z())
        {
            Ok(granted) => Some(granted),
            Err(_) => {
                let _ = env.exception_clear();
                Self::log_failure_once("call_static_method(granted)");
                None
            }
        }
    }
}

// ---- Callback context & native stream wrapper ----

/// Context passed as `userData` to AAudio callbacks. Owned by [`NativeStream`] via a raw `Box`
/// pointer that is reconstructed and dropped only after `AAudioStream_close` returns.
struct CallbackCtx {
    ring: Arc<SharedRing>,
    direction: Direction,
    use_i16: bool,
    channels: usize,
    owner: Weak<AndroidAudioStream>,
}

/// Real-time AAudio data callback: renders guest frames for output streams, stores microphone
/// frames for input streams.
///
/// Strict real-time invariants: zero BKL, zero mutexes, zero heap allocations, zero blocking calls.
unsafe extern "C" fn data_callback(
    stream: *mut AAudioStream,
    user_data: *mut c_void,
    audio_data: *mut c_void,
    num_frames: i32,
) -> AAudioDataCallbackResult {
    if user_data.is_null() || audio_data.is_null() || num_frames <= 0 {
        return AAUDIO_CALLBACK_RESULT_CONTINUE;
    }
    let ctx = unsafe { &*(user_data as *const CallbackCtx) };
    let samples = (num_frames as usize).saturating_mul(ctx.channels);
    if samples == 0 {
        return AAUDIO_CALLBACK_RESULT_CONTINUE;
    }

    let status = match ctx.direction {
        Direction::Capture => {
            // Frames the device captured that this app has not consumed yet: the host part of the
            // ALSA capture delay.
            let backlog = unsafe {
                AAudioStream_getFramesWritten(stream)
                    .saturating_sub(AAudioStream_getFramesRead(stream))
            }
            .clamp(0, 65_536) as u32;
            if ctx.use_i16 {
                let input =
                    unsafe { std::slice::from_raw_parts(audio_data.cast::<i16>(), samples) };
                ctx.ring.capture_i16(input, backlog)
            } else {
                let input =
                    unsafe { std::slice::from_raw_parts(audio_data.cast::<f32>(), samples) };
                ctx.ring.capture_f32(input, backlog)
            }
        }
        Direction::Playback => {
            // Estimate host pipeline delay from AAudio timestamp, falling back to burst size.
            let mut frame_pos: i64 = 0;
            let mut time_ns: i64 = 0;
            let extra_delay = if unsafe {
                AAudioStream_getTimestamp(
                    stream,
                    libc::CLOCK_MONOTONIC,
                    &mut frame_pos,
                    &mut time_ns,
                )
            } == AAUDIO_OK
            {
                let written = unsafe { AAudioStream_getFramesWritten(stream) };
                written.saturating_sub(frame_pos).clamp(0, 65_536) as u32
            } else {
                unsafe { AAudioStream_getFramesPerBurst(stream) }.max(0) as u32
            };
            if ctx.use_i16 {
                let out =
                    unsafe { std::slice::from_raw_parts_mut(audio_data.cast::<i16>(), samples) };
                ctx.ring.render_playback_i16(out, extra_delay)
            } else {
                let out =
                    unsafe { std::slice::from_raw_parts_mut(audio_data.cast::<f32>(), samples) };
                ctx.ring.render_playback_f32(out, extra_delay)
            }
        }
    };

    match status {
        RenderStatus::Continue => AAUDIO_CALLBACK_RESULT_CONTINUE,
        RenderStatus::Stop => AAUDIO_CALLBACK_RESULT_STOP,
    }
}

/// AAudio disconnect/error callback. Never closes or stops the stream on this thread; queues
/// asynchronous recovery on the backend's reconnect worker thread instead.
unsafe extern "C" fn error_callback(
    _stream: *mut AAudioStream,
    user_data: *mut c_void,
    error: AAudioResult,
) {
    if user_data.is_null() {
        return;
    }
    let ctx = unsafe { &*(user_data as *const CallbackCtx) };
    if let Some(owner) = ctx.owner.upgrade() {
        owner.enqueue_reconnect(error);
    }
}

struct NativeStream {
    raw: *mut AAudioStream,
    ctx_raw: *mut CallbackCtx,
}

// Safety: AAudioStream pointers are only mutated under `AndroidAudioStream::slot`'s mutex.
unsafe impl Send for NativeStream {}

impl Drop for NativeStream {
    fn drop(&mut self) {
        unsafe {
            let _ = AAudioStream_requestStop(self.raw);
            let _ = AAudioStream_close(self.raw);
            // AAudioStream_close guarantees all callbacks have completed before returning.
            drop(Box::from_raw(self.ctx_raw));
        }
    }
}

impl NativeStream {
    fn open(
        params: &StreamParams,
        ring: &Arc<SharedRing>,
        owner: &Weak<AndroidAudioStream>,
    ) -> Result<Self, AAudioResult> {
        // Prefer FLOAT for headroom and uniform conversion; fall back to I16 if rejected.
        match Self::open_with_format(params, ring, owner, AAUDIO_FORMAT_PCM_FLOAT) {
            Ok(s) => Ok(s),
            Err(_) => Self::open_with_format(params, ring, owner, AAUDIO_FORMAT_PCM_I16),
        }
    }

    fn open_with_format(
        params: &StreamParams,
        ring: &Arc<SharedRing>,
        owner: &Weak<AndroidAudioStream>,
        req_format: AAudioFormat,
    ) -> Result<Self, AAudioResult> {
        let mut builder: *mut AAudioStreamBuilder = ptr::null_mut();
        let rc = unsafe { AAudio_createStreamBuilder(&mut builder) };
        if rc != AAUDIO_OK || builder.is_null() {
            return Err(rc);
        }

        let ctx_raw = Box::into_raw(Box::new(CallbackCtx {
            ring: ring.clone(),
            direction: params.direction,
            use_i16: req_format == AAUDIO_FORMAT_PCM_I16,
            channels: params.channels as usize,
            owner: owner.clone(),
        }));

        let perf_mode = match params.latency {
            LatencyHint::LowLatency => AAUDIO_PERFORMANCE_MODE_LOW_LATENCY,
            LatencyHint::Default => AAUDIO_PERFORMANCE_MODE_NONE,
        };

        unsafe {
            match params.direction {
                Direction::Playback => {
                    AAudioStreamBuilder_setDirection(builder, AAUDIO_DIRECTION_OUTPUT);
                    AAudioStreamBuilder_setUsage(builder, AAUDIO_USAGE_MEDIA);
                    AAudioStreamBuilder_setContentType(builder, AAUDIO_CONTENT_TYPE_MUSIC);
                }
                Direction::Capture => {
                    AAudioStreamBuilder_setDirection(builder, AAUDIO_DIRECTION_INPUT);
                    AAudioStreamBuilder_setInputPreset(
                        builder,
                        AAUDIO_INPUT_PRESET_VOICE_RECOGNITION,
                    );
                }
            }
            AAudioStreamBuilder_setSharingMode(builder, AAUDIO_SHARING_MODE_SHARED);
            AAudioStreamBuilder_setFormat(builder, req_format);
            AAudioStreamBuilder_setSampleRate(builder, params.rate as i32);
            AAudioStreamBuilder_setChannelCount(builder, params.channels as i32);
            AAudioStreamBuilder_setPerformanceMode(builder, perf_mode);
            AAudioStreamBuilder_setDataCallback(
                builder,
                Some(data_callback),
                ctx_raw as *mut c_void,
            );
            AAudioStreamBuilder_setErrorCallback(
                builder,
                Some(error_callback),
                ctx_raw as *mut c_void,
            );
        }

        let mut raw: *mut AAudioStream = ptr::null_mut();
        let rc = unsafe { AAudioStreamBuilder_openStream(builder, &mut raw) };
        unsafe {
            let _ = AAudioStreamBuilder_delete(builder);
        }
        if rc != AAUDIO_OK || raw.is_null() {
            unsafe {
                drop(Box::from_raw(ctx_raw));
            }
            return Err(rc);
        }

        let stream = Self { raw, ctx_raw };
        // Verify the opened format matches what the callback expects (Drop closes on mismatch).
        let actual_fmt = unsafe { AAudioStream_getFormat(stream.raw) };
        if actual_fmt != req_format {
            return Err(AAUDIO_ERROR_INVALID_FORMAT);
        }

        Ok(stream)
    }
}

// ---- Reconnect worker & backend ----

struct ReconnectQueue {
    state: Mutex<ReconnectState>,
    cv: Condvar,
}

struct ReconnectState {
    shutdown: bool,
    pending: Vec<Weak<AndroidAudioStream>>,
}

impl ReconnectQueue {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(ReconnectState {
                shutdown: false,
                pending: Vec::new(),
            }),
            cv: Condvar::new(),
        })
    }

    fn push(&self, stream: Weak<AndroidAudioStream>) {
        let mut g = lock_unpoisoned(&self.state);
        if g.shutdown {
            return;
        }
        g.pending.push(stream);
        self.cv.notify_one();
    }

    /// Waits up to `delay` for a shutdown notification; returns `true` if shutdown was signaled.
    fn wait_shutdown(&self, delay: Duration) -> bool {
        let deadline = Instant::now() + delay;
        let mut g = lock_unpoisoned(&self.state);
        while !g.shutdown {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                break;
            };
            let (next, res) = self
                .cv
                .wait_timeout(g, rem)
                .unwrap_or_else(PoisonError::into_inner);
            g = next;
            if res.timed_out() {
                break;
            }
        }
        g.shutdown
    }

    fn signal_shutdown(&self) {
        let mut g = lock_unpoisoned(&self.state);
        g.shutdown = true;
        g.pending.clear();
        self.cv.notify_all();
    }
}

struct StreamSlot {
    native: Option<NativeStream>,
    closed: bool,
}

struct AndroidAudioStream {
    params: StreamParams,
    ring: Arc<SharedRing>,
    slot: Mutex<StreamSlot>,
    reconnect_pending: AtomicBool,
    reconnect_queue: Arc<ReconnectQueue>,
    self_weak: Weak<AndroidAudioStream>,
}

impl AndroidAudioStream {
    fn enqueue_reconnect(&self, error: AAudioResult) {
        if error != AAUDIO_ERROR_DISCONNECTED {
            eprintln!("appine-audio: stream error: {}", result_text(error));
        }
        if self
            .reconnect_pending
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            self.reconnect_queue.push(self.self_weak.clone());
        }
    }

    fn reconnect(self: &Arc<Self>, shutdown: &AtomicBool) {
        self.reconnect_pending.store(false, Ordering::Release);
        let old = {
            let mut slot = lock_unpoisoned(&self.slot);
            if slot.closed || shutdown.load(Ordering::Acquire) {
                return;
            }
            slot.native.take()
        };
        drop(old);

        // Bounded retries across Bluetooth/headset route transitions.
        const BACKOFF_MS: [u64; 5] = [20, 40, 80, 120, 200];
        let mut last_err = AAUDIO_OK;
        for (attempt, &delay_ms) in BACKOFF_MS.iter().enumerate() {
            if shutdown.load(Ordering::Acquire) || lock_unpoisoned(&self.slot).closed {
                return;
            }
            if attempt > 0
                && self
                    .reconnect_queue
                    .wait_shutdown(Duration::from_millis(delay_ms))
            {
                return;
            }
            match NativeStream::open(&self.params, &self.ring, &self.self_weak) {
                Ok(new_native) => {
                    let mut slot = lock_unpoisoned(&self.slot);
                    if slot.closed || shutdown.load(Ordering::Acquire) {
                        drop(slot);
                        drop(new_native);
                        return;
                    }
                    // A draining capture stream is already stopped; draining playback still plays.
                    let ring_state = self.ring.state().state.load(Ordering::Acquire);
                    if ring_state == pcm_state::RUNNING
                        || (ring_state == pcm_state::DRAINING
                            && self.params.direction == Direction::Playback)
                    {
                        let rc = unsafe { AAudioStream_requestStart(new_native.raw) };
                        if rc != AAUDIO_OK {
                            last_err = rc;
                            drop(slot);
                            drop(new_native);
                            continue;
                        }
                    }
                    slot.native = Some(new_native);
                    return;
                }
                Err(rc) => {
                    last_err = rc;
                }
            }
        }

        if !shutdown.load(Ordering::Acquire) {
            eprintln!(
                "appine-audio: failed to reconnect AAudio stream after route change: {}",
                result_text(last_err)
            );
            self.ring.state().mark_disconnected();
        }
    }

    fn handle_state_rc(&self, rc: AAudioResult) -> Result<(), Errno> {
        match rc {
            AAUDIO_OK => Ok(()),
            AAUDIO_ERROR_DISCONNECTED => {
                self.enqueue_reconnect(rc);
                Ok(())
            }
            _ => Err(Errno::EIO),
        }
    }
}

impl AudioStream for AndroidAudioStream {
    fn start(&self) -> Result<(), Errno> {
        let mut slot = lock_unpoisoned(&self.slot);
        if slot.closed {
            return Err(Errno::ENODEV);
        }
        let native = match &slot.native {
            Some(n) => n,
            None => {
                let opened = NativeStream::open(&self.params, &self.ring, &self.self_weak)
                    .map_err(|_| Errno::ENODEV)?;
                slot.native.insert(opened)
            }
        };
        self.handle_state_rc(unsafe { AAudioStream_requestStart(native.raw) })
    }

    fn stop(&self) {
        let slot = lock_unpoisoned(&self.slot);
        if let Some(native) = &slot.native {
            unsafe {
                let _ = AAudioStream_requestStop(native.raw);
            }
        }
    }

    fn pause(&self, paused: bool) -> Result<(), Errno> {
        let slot = lock_unpoisoned(&self.slot);
        if slot.closed {
            return Err(Errno::ENODEV);
        }
        let Some(native) = &slot.native else {
            return Ok(());
        };
        let rc = unsafe {
            if paused {
                match self.params.direction {
                    Direction::Playback => AAudioStream_requestPause(native.raw),
                    // AAudio input streams return AAUDIO_ERROR_UNIMPLEMENTED from requestPause;
                    // NDK AAudio.h directs input callers to stop and re-start on resume.
                    Direction::Capture => AAudioStream_requestStop(native.raw),
                }
            } else {
                AAudioStream_requestStart(native.raw)
            }
        };
        self.handle_state_rc(rc)
    }

    fn close(&self) {
        let old = {
            let mut slot = lock_unpoisoned(&self.slot);
            slot.closed = true;
            slot.native.take()
        };
        drop(old);
    }
}

impl Drop for AndroidAudioStream {
    fn drop(&mut self) {
        self.close();
    }
}

/// Process-local Android NDK AAudio backend attached to a `Machine`.
pub(super) struct AndroidAudioBackend {
    permission: Option<PermissionBridge>,
    shutdown: Arc<AtomicBool>,
    reconnect_queue: Arc<ReconnectQueue>,
    worker: Mutex<Option<JoinHandle<()>>>,
    streams: Mutex<Vec<Weak<AndroidAudioStream>>>,
}

impl AndroidAudioBackend {
    pub(super) fn new(env: &mut JNIEnv<'_>) -> Arc<Self> {
        Arc::new(Self {
            permission: PermissionBridge::new(env),
            shutdown: Arc::new(AtomicBool::new(false)),
            reconnect_queue: ReconnectQueue::new(),
            worker: Mutex::new(None),
            streams: Mutex::new(Vec::new()),
        })
    }

    fn ensure_worker(&self) {
        let mut guard = lock_unpoisoned(&self.worker);
        if guard.is_some() || self.shutdown.load(Ordering::Acquire) {
            return;
        }
        let queue = self.reconnect_queue.clone();
        let shutdown = self.shutdown.clone();
        if let Ok(handle) = thread::Builder::new()
            .name("audio-reconnect".into())
            .spawn(move || reconnect_loop(queue, shutdown))
        {
            *guard = Some(handle);
        }
    }

    /// Opens a shared AAudio stream in `params.direction` bound to `ring` (playback or capture).
    fn open_stream(
        &self,
        params: &StreamParams,
        ring: Arc<SharedRing>,
    ) -> Result<Arc<dyn AudioStream>, Errno> {
        if self.shutdown.load(Ordering::Acquire) {
            return Err(Errno::ENODEV);
        }
        self.ensure_worker();

        let stream = Arc::new_cyclic(|weak| AndroidAudioStream {
            params: *params,
            ring: ring.clone(),
            slot: Mutex::new(StreamSlot {
                native: None,
                closed: false,
            }),
            reconnect_pending: AtomicBool::new(false),
            reconnect_queue: self.reconnect_queue.clone(),
            self_weak: weak.clone(),
        });
        let weak = Arc::downgrade(&stream);

        let native = match NativeStream::open(params, &ring, &weak) {
            Ok(n) => n,
            Err(rc) => {
                eprintln!(
                    "appine-audio: cannot open AAudio {:?} stream ({} Hz, {} ch): {}",
                    params.direction,
                    params.rate,
                    params.channels,
                    result_text(rc)
                );
                return Err(Errno::ENODEV);
            }
        };
        {
            let mut slot = lock_unpoisoned(&stream.slot);
            if self.shutdown.load(Ordering::Acquire) {
                slot.closed = true;
                drop(slot);
                drop(native);
                return Err(Errno::ENODEV);
            }
            slot.native = Some(native);
        }
        {
            let mut list = lock_unpoisoned(&self.streams);
            list.retain(|w| w.strong_count() > 0);
            list.push(weak);
        }
        Ok(stream)
    }
}

fn reconnect_loop(queue: Arc<ReconnectQueue>, shutdown: Arc<AtomicBool>) {
    loop {
        let batch = {
            let mut g = lock_unpoisoned(&queue.state);
            while !g.shutdown && g.pending.is_empty() {
                g = queue.cv.wait(g).unwrap_or_else(PoisonError::into_inner);
            }
            if g.shutdown {
                return;
            }
            std::mem::take(&mut g.pending)
        };
        for weak in batch {
            if shutdown.load(Ordering::Acquire) {
                return;
            }
            if let Some(stream) = weak.upgrade() {
                stream.reconnect(&shutdown);
            }
        }
    }
}

impl AudioBackend for AndroidAudioBackend {
    fn open_playback(
        &self,
        params: &StreamParams,
        ring: Arc<SharedRing>,
    ) -> Result<Arc<dyn AudioStream>, Errno> {
        self.open_stream(params, ring)
    }

    /// Recording needs the user's `RECORD_AUDIO` grant. Asking for it would need an activity in
    /// the foreground, which a guest `open` on a kernel thread does not have, so the open fails
    /// with `EACCES` until the user allows the microphone in the app's settings (or
    /// `pm grant <package> android.permission.RECORD_AUDIO`).
    fn capture_access(&self) -> Result<(), Errno> {
        if self.shutdown.load(Ordering::Acquire) {
            return Err(Errno::ENODEV);
        }
        if self
            .permission
            .as_ref()
            .and_then(PermissionBridge::record_audio_granted)
            == Some(false)
        {
            static LOGGED: AtomicBool = AtomicBool::new(false);
            if !LOGGED.swap(true, Ordering::Relaxed) {
                eprintln!(
                    "appine-audio: microphone refused to the guest: RECORD_AUDIO is not granted \
                     (allow Microphone in the app's permissions)"
                );
            }
            return Err(Errno::EACCES);
        }
        Ok(())
    }

    fn open_capture(
        &self,
        params: &StreamParams,
        ring: Arc<SharedRing>,
    ) -> Result<Arc<dyn AudioStream>, Errno> {
        self.open_stream(params, ring)
    }

    fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        self.reconnect_queue.signal_shutdown();
        let worker = lock_unpoisoned(&self.worker).take();
        if let Some(handle) = worker {
            let _ = handle.join();
        }
        let streams: Vec<Arc<AndroidAudioStream>> = {
            let mut list = lock_unpoisoned(&self.streams);
            let active = list.iter().filter_map(Weak::upgrade).collect();
            list.clear();
            active
        };
        for s in streams {
            s.close();
        }
    }
}

impl Drop for AndroidAudioBackend {
    fn drop(&mut self) {
        self.shutdown();
    }
}
