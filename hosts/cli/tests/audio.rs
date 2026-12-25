//! End-to-end guest audio integration tests driven through [`Machine::start_with_devices`] with a
//! test-only wall-clock-paced null audio backend (`PacedNullAudioBackend`), requiring neither host
//! sound hardware nor CLI options on `appine-run`.
//!
//! Offline cases build `tests/guest/audio.c` statically with `musl-gcc` and run across both Tier 0
//! and Tier 1 in per-test empty stores. An optional networked Alpine case (`APPINE_NETWORK_TESTS=1`)
//! exercises real `alsa-utils` (`aplay`, `amixer`, `speaker-test` RW/MMAP) and a compiled
//! `libasound` (`-lasound`) test covering `snd_ctl`, `snd_pcm`, chmaps, and `snd_timer`.
#![cfg(all(target_os = "linux", target_arch = "aarch64"))]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use appine_kernel::audio::{
    AudioBackend, AudioStream, Direction, RenderStatus, SharedRing, StreamParams,
};
use appine_kernel::errno::Errno;
use appine_kernel::{ExitStatus, Machine, MachineOptions, Stdio, Tier};

const PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const TIERS: [Tier; 2] = [Tier::Interpreter, Tier::Dbt];

fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---- PacedNullAudioBackend (test-only wall-clock consumer) ----

#[derive(Debug, Clone)]
struct StreamStats {
    params: StreamParams,
    rendered_frames: u64,
    nonzero_samples: u64,
    peak_abs: f32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PacerMode {
    Idle,
    Running,
    Paused,
}

struct PacerState {
    mode: PacerMode,
    closed: bool,
}

struct PacedNullStream {
    state: Arc<(Mutex<PacerState>, Condvar)>,
    thread: Mutex<Option<JoinHandle<()>>>,
    closed_once: AtomicBool,
    closed_counter: Arc<AtomicUsize>,
}

impl PacedNullStream {
    fn spawn(
        params: StreamParams,
        ring: Arc<SharedRing>,
        stats_slot: Arc<Mutex<StreamStats>>,
        closed_counter: Arc<AtomicUsize>,
    ) -> Result<Arc<Self>, Errno> {
        let state = Arc::new((
            Mutex::new(PacerState {
                mode: PacerMode::Idle,
                closed: false,
            }),
            Condvar::new(),
        ));
        let thread_state = Arc::clone(&state);
        let handle = std::thread::Builder::new()
            .name("null-audio".into())
            .spawn(move || pacer_loop(params, ring, thread_state, stats_slot))
            .map_err(|_| Errno::ENOMEM)?;
        Ok(Arc::new(Self {
            state,
            thread: Mutex::new(Some(handle)),
            closed_once: AtomicBool::new(false),
            closed_counter,
        }))
    }
}

fn pacer_loop(
    params: StreamParams,
    ring: Arc<SharedRing>,
    state: Arc<(Mutex<PacerState>, Condvar)>,
    stats_slot: Arc<Mutex<StreamStats>>,
) {
    let channels = params.channels.max(1) as usize;
    let max_tick_frames = (params.buffer_frames as usize).saturating_mul(2).max(256);
    let mut render_buf = vec![0.0f32; max_tick_frames * channels];
    let tick = Duration::from_millis(2);

    let (lock, cvar) = &*state;
    loop {
        let mut guard = lock_unpoisoned(lock);
        while !guard.closed && guard.mode != PacerMode::Running {
            guard = cvar.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        if guard.closed {
            break;
        }
        drop(guard);

        let mut last = Instant::now();
        let mut frac_frames = 0.0f64;
        let mut phase_frame: u64 = 0;

        loop {
            let guard = lock_unpoisoned(lock);
            let (guard, _) = cvar
                .wait_timeout(guard, tick)
                .unwrap_or_else(|e| e.into_inner());
            if guard.closed || guard.mode != PacerMode::Running {
                break;
            }
            drop(guard);

            let now = Instant::now();
            let elapsed = now.saturating_duration_since(last);
            last = now;

            let exact = elapsed.as_secs_f64() * params.rate as f64 + frac_frames;
            let raw_frames = exact.floor() as usize;
            frac_frames = exact - raw_frames as f64;
            if raw_frames == 0 {
                continue;
            }
            let frames = raw_frames.min(max_tick_frames);
            let sample_count = frames * channels;
            let status = match params.direction {
                Direction::Playback => ring.render_playback_f32(&mut render_buf[..sample_count], 0),
                Direction::Capture => {
                    let rate = params.rate.max(1) as f64;
                    for i in 0..frames {
                        let angle =
                            2.0 * std::f64::consts::PI * 440.0 * (phase_frame + i as u64) as f64
                                / rate;
                        let s = (0.5 * angle.sin()) as f32;
                        let base = i * channels;
                        render_buf[base..base + channels].fill(s);
                    }
                    phase_frame = phase_frame.wrapping_add(frames as u64);
                    ring.capture_f32(&render_buf[..sample_count], 0)
                }
            };

            let mut peak = 0.0f32;
            let mut nonzero = 0u64;
            for &s in &render_buf[..sample_count] {
                let a = s.abs();
                if a > peak {
                    peak = a;
                }
                if a > 1e-6 {
                    nonzero += 1;
                }
            }
            {
                let mut st = lock_unpoisoned(&stats_slot);
                st.rendered_frames = st.rendered_frames.saturating_add(frames as u64);
                st.nonzero_samples = st.nonzero_samples.saturating_add(nonzero);
                if peak > st.peak_abs {
                    st.peak_abs = peak;
                }
            }

            if status == RenderStatus::Stop {
                let mut guard = lock_unpoisoned(lock);
                if guard.mode == PacerMode::Running {
                    guard.mode = PacerMode::Idle;
                }
                break;
            }
        }
    }
}

impl AudioStream for PacedNullStream {
    fn start(&self) -> Result<(), Errno> {
        let (lock, cvar) = &*self.state;
        let mut guard = lock_unpoisoned(lock);
        if guard.closed {
            return Err(Errno::ENODEV);
        }
        guard.mode = PacerMode::Running;
        cvar.notify_one();
        Ok(())
    }

    fn stop(&self) {
        let (lock, cvar) = &*self.state;
        let mut guard = lock_unpoisoned(lock);
        guard.mode = PacerMode::Idle;
        cvar.notify_one();
    }

    fn pause(&self, paused: bool) -> Result<(), Errno> {
        let (lock, cvar) = &*self.state;
        let mut guard = lock_unpoisoned(lock);
        if guard.closed {
            return Err(Errno::ENODEV);
        }
        guard.mode = if paused {
            PacerMode::Paused
        } else {
            PacerMode::Running
        };
        cvar.notify_one();
        Ok(())
    }

    fn close(&self) {
        {
            let (lock, cvar) = &*self.state;
            let mut guard = lock_unpoisoned(lock);
            guard.closed = true;
            guard.mode = PacerMode::Idle;
            cvar.notify_all();
        }
        if let Some(handle) = lock_unpoisoned(&self.thread).take() {
            let _ = handle.join();
        }
        if !self.closed_once.swap(true, Ordering::AcqRel) {
            self.closed_counter.fetch_add(1, Ordering::AcqRel);
        }
    }
}

impl Drop for PacedNullStream {
    fn drop(&mut self) {
        self.close();
    }
}

struct PacedNullAudioBackend {
    streams: Mutex<Vec<Arc<PacedNullStream>>>,
    stats: Mutex<Vec<Arc<Mutex<StreamStats>>>>,
    opened: AtomicUsize,
    closed: Arc<AtomicUsize>,
    capture_denied: AtomicI32,
}

impl PacedNullAudioBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            streams: Mutex::new(Vec::new()),
            stats: Mutex::new(Vec::new()),
            opened: AtomicUsize::new(0),
            closed: Arc::new(AtomicUsize::new(0)),
            capture_denied: AtomicI32::new(0),
        })
    }

    fn deny_capture(&self, errno: Errno) {
        self.capture_denied.store(errno.0, Ordering::Release);
    }

    fn open_paced(
        &self,
        params: &StreamParams,
        ring: Arc<SharedRing>,
    ) -> Result<Arc<dyn AudioStream>, Errno> {
        let stats_slot = Arc::new(Mutex::new(StreamStats {
            params: *params,
            rendered_frames: 0,
            nonzero_samples: 0,
            peak_abs: 0.0,
        }));
        let stream = PacedNullStream::spawn(
            *params,
            ring,
            Arc::clone(&stats_slot),
            Arc::clone(&self.closed),
        )?;
        self.opened.fetch_add(1, Ordering::AcqRel);
        lock_unpoisoned(&self.stats).push(stats_slot);
        lock_unpoisoned(&self.streams).push(Arc::clone(&stream));
        Ok(stream)
    }

    fn opened_count(&self) -> usize {
        self.opened.load(Ordering::Acquire)
    }

    fn closed_count(&self) -> usize {
        self.closed.load(Ordering::Acquire)
    }

    fn snapshot_stats(&self) -> Vec<StreamStats> {
        lock_unpoisoned(&self.stats)
            .iter()
            .map(|slot| lock_unpoisoned(slot).clone())
            .collect()
    }
}

impl AudioBackend for PacedNullAudioBackend {
    fn open_playback(
        &self,
        params: &StreamParams,
        ring: Arc<SharedRing>,
    ) -> Result<Arc<dyn AudioStream>, Errno> {
        assert_eq!(params.direction, Direction::Playback);
        self.open_paced(params, ring)
    }

    fn capture_access(&self) -> Result<(), Errno> {
        match self.capture_denied.load(Ordering::Acquire) {
            0 => Ok(()),
            e => Err(Errno(e)),
        }
    }

    fn open_capture(
        &self,
        params: &StreamParams,
        ring: Arc<SharedRing>,
    ) -> Result<Arc<dyn AudioStream>, Errno> {
        assert_eq!(params.direction, Direction::Capture);
        self.open_paced(params, ring)
    }

    fn shutdown(&self) {
        let streams = std::mem::take(&mut *lock_unpoisoned(&self.streams));
        for s in streams {
            s.close();
        }
    }
}

// ---- Test helpers ----

fn output(name: &str) -> (PathBuf, PathBuf) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let tmp = dir.join(format!("audio-{name}.{}.{n}", std::process::id()));
    (dir.join(format!("audio-{name}")), tmp)
}

fn build_c_guest(name: &str) -> Option<PathBuf> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/guest")
        .join(format!("{name}.c"));
    let (out, tmp) = output(name);
    let status = Command::new("musl-gcc")
        .args([
            "-static", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread", "-o",
        ])
        .arg(&tmp)
        .arg(&src)
        .arg("-lm")
        .status();
    let Ok(status) = status else {
        assert!(
            std::env::var_os("APPINE_REQUIRE_MUSL").is_none_or(|v| v != "1"),
            "musl-gcc not found; install musl-tools"
        );
        eprintln!("skipping {name}: musl-gcc not found");
        return None;
    };
    assert!(status.success(), "compiling {} failed", src.display());
    std::fs::rename(&tmp, &out).unwrap();
    Some(out)
}

struct TempDir(PathBuf);

impl TempDir {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn audio_guest_bytes() -> Option<&'static [u8]> {
    static BYTES: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    BYTES
        .get_or_init(|| build_c_guest("audio").map(|p| std::fs::read(p).unwrap()))
        .as_deref()
}

fn assert_guest_ok(tier: Tier, status: ExitStatus, text: &str) {
    assert_eq!(status, ExitStatus::Exited(0), "tier {tier:?}:\n{text}");
    assert!(
        text.ends_with("all ok\r\n") || text.ends_with("all ok\n"),
        "tier {tier:?}:\n{text}"
    );
    assert!(
        !text.contains("appine: internal error"),
        "tier {tier:?}:\n{text}"
    );
}

fn make_empty_store(tag: &str) -> TempDir {
    let (_, empty_dir) = output(&format!("{tag}-empty"));
    let (_, tar_path) = output(&format!("{tag}-empty.tar.gz"));
    let (_, store) = output(&format!("{tag}-store"));
    let _ = std::fs::remove_dir_all(&empty_dir);
    let _ = std::fs::remove_file(&tar_path);
    let _ = std::fs::remove_dir_all(&store);
    std::fs::create_dir_all(&empty_dir).unwrap();
    let tar = Command::new("tar")
        .args(["-czf"])
        .arg(&tar_path)
        .args(["-C"])
        .arg(&empty_dir)
        .arg(".")
        .status()
        .expect("tar failed");
    assert!(tar.success(), "creating empty rootfs tarball failed");
    appine_kernel::import_rootfs(&store, &tar_path).unwrap();
    let _ = std::fs::remove_dir_all(&empty_dir);
    let _ = std::fs::remove_file(&tar_path);
    TempDir(store)
}

fn read_console_all(machine: &Machine, id: u32) -> String {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match machine.read_console(id, &mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) => panic!("read_console failed: {e:?}"),
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn run_audio_guest(
    program_bytes: &[u8],
    mode: &str,
    tier: Tier,
    audio: Option<Arc<PacedNullAudioBackend>>,
) -> (ExitStatus, String) {
    let store = make_empty_store(&format!("audio-{mode}-{tier:?}"));
    appine_kernel::write_file(store.path(), "/audio", program_bytes, 0o755, true, 0, 0).unwrap();

    let options = MachineOptions {
        tier,
        native_guest: None,
        rootfs: Some(store.path().to_path_buf()),
        memory_limit: None,
        low_port_offset: None,
        always_map_low_ports: false,
        exception_trace: false,
    };
    let backend: Option<Arc<dyn AudioBackend>> = audio
        .as_ref()
        .map(|b| Arc::clone(b) as Arc<dyn AudioBackend>);
    let machine = Machine::start_with_devices(&options, None, backend, None).unwrap();
    let console = machine.open_console(24, 120).unwrap();
    let argv = [b"audio".to_vec(), mode.as_bytes().to_vec()];
    let env = [PATH.as_bytes().to_vec()];
    let pid = machine
        .spawn(b"/audio", &argv, &env, Stdio::Console(console))
        .unwrap();
    let text = read_console_all(&machine, console);
    let status = machine.wait(pid);
    let kills = machine.take_kills();
    let _ = machine.close_console(console);
    drop(machine);

    assert!(
        kills.is_empty(),
        "tier {tier:?} mode={mode}: unexpected kernel kills: {kills:?}\noutput:\n{text}"
    );
    (status, text)
}

fn find_alpine_tarball() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("APPINE_ROOTFS_TARBALL") {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Some(path);
        }
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/rootfs");
    let mut best: Option<(Vec<u64>, PathBuf)> = None;
    for entry in std::fs::read_dir(&dir).ok()?.flatten() {
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        let Some(ver) = s
            .strip_prefix("alpine-minirootfs-")
            .and_then(|v| v.strip_suffix("-aarch64.tar.gz"))
        else {
            continue;
        };
        let key: Vec<u64> = ver.split('.').filter_map(|p| p.parse().ok()).collect();
        if best.as_ref().is_none_or(|(bk, _)| key > *bk) {
            best = Some((key, entry.path()));
        }
    }
    best.map(|(_, p)| p)
}

// ---- Offline Tier 0 + Tier 1 integration tests ----

#[test]
fn audio_devices_absent_without_backend() {
    let Some(bytes) = audio_guest_bytes() else {
        return;
    };
    for tier in TIERS {
        let (status, text) = run_audio_guest(bytes, "absent", tier, None);
        assert_guest_ok(tier, status, &text);
    }
}

#[test]
fn audio_alsa_guest_suite() {
    let Some(bytes) = audio_guest_bytes() else {
        return;
    };
    for tier in TIERS {
        let backend = PacedNullAudioBackend::new();
        let (status, text) = run_audio_guest(bytes, "all", tier, Some(Arc::clone(&backend)));
        assert_guest_ok(tier, status, &text);

        let opened = backend.opened_count();
        let closed = backend.closed_count();
        assert!(
            opened >= 12,
            "tier {tier:?}: expected >= 12 opened streams, got {opened}"
        );
        assert_eq!(
            opened, closed,
            "tier {tier:?}: leaked audio streams (opened={opened}, closed={closed})"
        );

        let stats = backend.snapshot_stats();
        let total_frames: u64 = stats.iter().map(|s| s.rendered_frames).sum();
        let total_nonzero: u64 = stats.iter().map(|s| s.nonzero_samples).sum();
        assert!(
            total_frames > 10_000,
            "tier {tier:?}: expected > 10000 rendered frames, got {total_frames}"
        );
        assert!(
            total_nonzero > 10_000,
            "tier {tier:?}: expected non-zero PCM output, got {total_nonzero}"
        );
    }
}

#[test]
fn audio_waveform_gain_and_mute_scaling() {
    let Some(bytes) = audio_guest_bytes() else {
        return;
    };
    for tier in TIERS {
        let backend = PacedNullAudioBackend::new();
        let (status, text) = run_audio_guest(bytes, "waveform", tier, Some(Arc::clone(&backend)));
        assert_guest_ok(tier, status, &text);
        assert_eq!(backend.opened_count(), 3, "tier {tier:?}");
        assert_eq!(backend.closed_count(), 3, "tier {tier:?}");

        let stats = backend.snapshot_stats();
        assert_eq!(stats.len(), 3, "tier {tier:?}");
        for (i, s) in stats.iter().enumerate() {
            assert_eq!(s.params.rate, 48_000, "tier {tier:?} stream {i}");
            assert!(
                s.rendered_frames >= 960,
                "tier {tier:?} stream {i}: too few rendered frames ({})",
                s.rendered_frames
            );
        }
        // Stream 0: full volume (100, unmuted), 0.5-amplitude sine wave.
        assert!(
            (0.40..=0.55).contains(&stats[0].peak_abs),
            "tier {tier:?}: unexpected full-volume peak {}",
            stats[0].peak_abs
        );
        // Stream 1: mid volume (60, unmuted) must be clearly attenuated yet audible.
        assert!(
            stats[1].peak_abs > 0.01 && stats[1].peak_abs < stats[0].peak_abs * 0.7,
            "tier {tier:?}: unexpected attenuated peak {} vs full {}",
            stats[1].peak_abs,
            stats[0].peak_abs
        );
        // Stream 2: muted (switch=0) must render exact silence.
        assert_eq!(
            stats[2].peak_abs, 0.0,
            "tier {tier:?}: muted stream produced peak {}",
            stats[2].peak_abs
        );
        assert_eq!(
            stats[2].nonzero_samples, 0,
            "tier {tier:?}: muted stream produced {} non-zero samples",
            stats[2].nonzero_samples
        );
    }
}

#[test]
fn audio_capture_permission_denied() {
    let Some(bytes) = audio_guest_bytes() else {
        return;
    };
    for tier in TIERS {
        let backend = PacedNullAudioBackend::new();
        backend.deny_capture(Errno::EACCES);
        let (status, text) =
            run_audio_guest(bytes, "capture_denied", tier, Some(Arc::clone(&backend)));
        assert_guest_ok(tier, status, &text);
        assert_eq!(backend.opened_count(), 0, "tier {tier:?}");
        assert_eq!(backend.closed_count(), 0, "tier {tier:?}");
    }
}

// ---- Optional networked Alpine alsa-utils + libasound integration test ----

#[test]
fn alpine_alsa_utils_and_libasound_with_null_audio() {
    if std::env::var_os("APPINE_NETWORK_TESTS").is_none_or(|v| v != "1") {
        eprintln!("skipping network audio test: set APPINE_NETWORK_TESTS=1 to enable it");
        return;
    }
    let Some(tarball) = find_alpine_tarball() else {
        panic!("rootfs tarball not found; run scripts/fetch-rootfs");
    };
    let (_, store_path) = output("alpine-alsa-store");
    let _ = std::fs::remove_dir_all(&store_path);
    let store = TempDir(store_path);
    appine_kernel::import_rootfs(store.path(), &tarball).unwrap();

    let backend = PacedNullAudioBackend::new();
    let options = MachineOptions {
        tier: Tier::Dbt,
        native_guest: None,
        rootfs: Some(store.path().to_path_buf()),
        memory_limit: None,
        low_port_offset: None,
        always_map_low_ports: false,
        exception_trace: false,
    };
    let machine = Machine::start_with_devices(
        &options,
        None,
        Some(Arc::clone(&backend) as Arc<dyn AudioBackend>),
        None,
    )
    .unwrap();
    let console = machine.open_console(24, 120).unwrap();

    let mut env = vec![PATH.as_bytes().to_vec(), b"HOME=/root".to_vec()];
    for var in ["http_proxy", "https_proxy", "no_proxy"] {
        if let Ok(v) = std::env::var(var) {
            env.push(format!("{var}={v}").into_bytes());
        }
    }

    let script = r#"
set -eu
apk update
apk add alsa-utils alsa-lib-dev gcc musl-dev

aplay -l | grep -q "Appine"
aplay -L | grep -q "default"
arecord -l | grep -q "Appine"
amixer scontrols | grep -q "Master"
amixer sset Master 50%
amixer sset Master mute
amixer sset Master unmute
amixer sset Master 100%

# Real alsa-utils RW and MMAP playback
speaker-test -t sine -f 440 -c 2 -r 48000 -l 1
dd if=/dev/zero bs=19200 count=1 2>/dev/null | aplay -q -M -f S16_LE -r 48000 -c 2 -D hw:0,0

# Compile and run a real libasound test exercising snd_ctl, snd_pcm (RW/MMAP/chmap), snd_timer
cat << 'EOF' > /tmp/libasound_check.c
#include <alsa/asoundlib.h>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "libasound FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        return 1; \
    } \
} while (0)

int main(void) {
    /* 1. Control + TLV + invalid boolean rejection (kselftest mixer-test rule) */
    snd_ctl_t *ctl = NULL;
    CHECK(snd_ctl_open(&ctl, "hw:0", 0) == 0);
    snd_ctl_card_info_t *ci = NULL;
    snd_ctl_card_info_alloca(&ci);
    CHECK(snd_ctl_card_info(ctl, ci) == 0);
    CHECK(strcmp(snd_ctl_card_info_get_id(ci), "Appine") == 0);

    snd_ctl_elem_value_t *bad_bool = NULL;
    snd_ctl_elem_value_alloca(&bad_bool);
    snd_ctl_elem_value_set_numid(bad_bool, 2);
    snd_ctl_elem_value_set_boolean(bad_bool, 0, 2);
    CHECK(snd_ctl_elem_write(ctl, bad_bool) == -EINVAL);
    snd_ctl_close(ctl);

    /* 2. PCM RW playback + chmap query */
    snd_pcm_t *pcm = NULL;
    CHECK(snd_pcm_open(&pcm, "hw:0,0", SND_PCM_STREAM_PLAYBACK, 0) == 0);
    snd_pcm_chmap_query_t **maps = snd_pcm_query_chmaps(pcm);
    CHECK(maps != NULL && maps[0] != NULL);
    snd_pcm_free_chmaps(maps);
    CHECK(snd_pcm_set_params(pcm, SND_PCM_FORMAT_S16_LE, SND_PCM_ACCESS_RW_INTERLEAVED,
                             2, 48000, 0, 40000) == 0);
    short samples[480 * 2];
    for (int i = 0; i < 480; i++) {
        short v = (short)(16000.0 * sin(6.2831853 * 440.0 * i / 48000.0));
        samples[i * 2] = v;
        samples[i * 2 + 1] = v;
    }
    for (int p = 0; p < 4; p++) {
        snd_pcm_sframes_t n = snd_pcm_writei(pcm, samples, 480);
        CHECK(n == 480);
    }
    CHECK(snd_pcm_drain(pcm) == 0);
    snd_pcm_close(pcm);

    /* 3. PCM MMAP playback via libasound snd_pcm_mmap_writei */
    CHECK(snd_pcm_open(&pcm, "hw:0,0", SND_PCM_STREAM_PLAYBACK, 0) == 0);
    CHECK(snd_pcm_set_params(pcm, SND_PCM_FORMAT_S16_LE, SND_PCM_ACCESS_MMAP_INTERLEAVED,
                             2, 48000, 0, 40000) == 0);
    for (int p = 0; p < 4; p++) {
        snd_pcm_sframes_t n = snd_pcm_mmap_writei(pcm, samples, 480);
        CHECK(n == 480);
    }
    CHECK(snd_pcm_drain(pcm) == 0);
    snd_pcm_close(pcm);

    /* 4. PCM RW capture via libasound snd_pcm_readi */
    CHECK(snd_pcm_open(&pcm, "hw:0,0", SND_PCM_STREAM_CAPTURE, 0) == 0);
    CHECK(snd_pcm_set_params(pcm, SND_PCM_FORMAT_S16_LE, SND_PCM_ACCESS_RW_INTERLEAVED,
                             2, 48000, 0, 40000) == 0);
    short captured[480 * 2];
    memset(captured, 0, sizeof(captured));
    CHECK(snd_pcm_readi(pcm, captured, 480) == 480);
    int cap_nonzero = 0;
    for (int i = 0; i < 480 * 2; i++) {
        if (captured[i] != 0) cap_nonzero++;
    }
    CHECK(cap_nonzero > 0);
    CHECK(snd_pcm_drain(pcm) == 0);
    snd_pcm_close(pcm);

    /* 5. ALSA system timer through libasound */
    snd_timer_t *timer = NULL;
    CHECK(snd_timer_open(&timer, "hw:CLASS=1,SCLASS=0,CARD=0,DEV=0,SUBDEV=0",
                         SND_TIMER_OPEN_NONBLOCK) == 0);
    snd_timer_params_t *tp = NULL;
    snd_timer_params_alloca(&tp);
    snd_timer_params_set_auto_start(tp, 1);
    snd_timer_params_set_ticks(tp, 5);
    CHECK(snd_timer_params(timer, tp) == 0);
    CHECK(snd_timer_start(timer) == 0);
    struct pollfd pfd;
    CHECK(snd_timer_poll_descriptors(timer, &pfd, 1) == 1);
    CHECK(poll(&pfd, 1, 1000) == 1);
    snd_timer_read_t tr;
    CHECK(snd_timer_read(timer, &tr, sizeof(tr)) == (ssize_t)sizeof(tr));
    CHECK(tr.ticks >= 1);
    CHECK(snd_timer_stop(timer) == 0);
    snd_timer_close(timer);

    puts("libasound ok");
    return 0;
}
EOF
gcc -O2 -Wall -Wextra -Werror /tmp/libasound_check.c -lasound -lm -o /tmp/libasound_check
/tmp/libasound_check
"#;

    let argv = [b"sh".to_vec(), b"-c".to_vec(), script.as_bytes().to_vec()];
    let pid = machine
        .spawn(b"/bin/sh", &argv, &env, Stdio::Console(console))
        .unwrap();
    let text = read_console_all(&machine, console);
    let status = machine.wait(pid);
    let kills = machine.take_kills();
    let _ = machine.close_console(console);
    drop(machine);

    assert!(kills.is_empty(), "unexpected kills: {kills:?}\n{text}");
    assert_eq!(
        status,
        ExitStatus::Exited(0),
        "alpine alsa test failed:\n{text}"
    );
    assert!(text.contains("libasound ok"), "missing marker:\n{text}");
    assert_eq!(
        backend.opened_count(),
        backend.closed_count(),
        "leaked audio streams: opened={} closed={}",
        backend.opened_count(),
        backend.closed_count()
    );
    let stats = backend.snapshot_stats();
    assert!(
        stats.iter().any(|s| s.nonzero_samples > 0),
        "expected non-zero audio rendered by alsa-utils/libasound"
    );
}
