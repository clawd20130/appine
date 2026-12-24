use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::hw_params::SndInterval;
use super::*;
use crate::audio::{
    AudioBackend, AudioCard, AudioStream, Direction, LatencyHint, MAX_CAPTURE_SUBSTREAMS,
    MAX_PLAYBACK_SUBSTREAMS, RenderStatus, SampleFormat, SharedRing, StreamParams, pcm_state,
    tstamp_type,
};
use crate::errno::Errno;
use crate::fd::oflags;
use crate::kernel::{Cx, Kernel, Shared};
use crate::syscall::{fs, get, mem, poll, put};
use crate::uaccess::UserSlice;
use crate::vfs::store::Store;
use crate::vfs::{Vfs, dev};

struct MockAudioStream {
    params: StreamParams,
    ring: Arc<SharedRing>,
    started: AtomicBool,
    paused: AtomicBool,
    stopped: AtomicBool,
    closed: AtomicBool,
    pause_err: AtomicI32,
    closed_counter: Arc<AtomicUsize>,
    captured_f32: Mutex<Vec<f32>>,
    captured_i16: Mutex<Vec<i16>>,
}

impl MockAudioStream {
    fn step_f32(&self, frames: usize, extra_delay: u32) -> (Vec<f32>, RenderStatus) {
        let mut buf = vec![0.0f32; frames * self.params.channels as usize];
        let status = self.ring.render_playback_f32(&mut buf, extra_delay);
        self.captured_f32.lock().unwrap().extend_from_slice(&buf);
        (buf, status)
    }

    fn step_i16(&self, frames: usize, extra_delay: u32) -> (Vec<i16>, RenderStatus) {
        let mut buf = vec![0i16; frames * self.params.channels as usize];
        let status = self.ring.render_playback_i16(&mut buf, extra_delay);
        self.captured_i16.lock().unwrap().extend_from_slice(&buf);
        (buf, status)
    }

    /// Plays the host microphone for a capture stream: produces interleaved `input` frames.
    fn produce_f32(&self, input: &[f32], extra_delay: u32) -> RenderStatus {
        assert_eq!(self.params.direction, Direction::Capture);
        self.ring.capture_f32(input, extra_delay)
    }

    fn produce_i16(&self, input: &[i16], extra_delay: u32) -> RenderStatus {
        assert_eq!(self.params.direction, Direction::Capture);
        self.ring.capture_i16(input, extra_delay)
    }
}

impl AudioStream for MockAudioStream {
    fn start(&self) -> Result<(), Errno> {
        self.started.store(true, Ordering::SeqCst);
        self.stopped.store(false, Ordering::SeqCst);
        self.paused.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        self.started.store(false, Ordering::SeqCst);
    }

    fn pause(&self, paused: bool) -> Result<(), Errno> {
        let err = self.pause_err.load(Ordering::SeqCst);
        if err != 0 {
            return Err(Errno(err));
        }
        self.paused.store(paused, Ordering::SeqCst);
        Ok(())
    }

    fn close(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            self.closed_counter.fetch_add(1, Ordering::SeqCst);
        }
    }
}

struct MockAudioBackend {
    streams: Mutex<Vec<Arc<MockAudioStream>>>,
    opened_count: AtomicUsize,
    closed_count: Arc<AtomicUsize>,
    shutdown_count: AtomicUsize,
    /// Errno `capture_access` returns (0: recording allowed), like a missing Android permission.
    capture_denied: AtomicI32,
}

impl MockAudioBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            streams: Mutex::new(Vec::new()),
            opened_count: AtomicUsize::new(0),
            closed_count: Arc::new(AtomicUsize::new(0)),
            shutdown_count: AtomicUsize::new(0),
            capture_denied: AtomicI32::new(0),
        })
    }

    fn open_stream(&self, params: &StreamParams, ring: Arc<SharedRing>) -> Arc<MockAudioStream> {
        self.opened_count.fetch_add(1, Ordering::SeqCst);
        let s = Arc::new(MockAudioStream {
            params: *params,
            ring,
            started: AtomicBool::new(false),
            paused: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            pause_err: AtomicI32::new(0),
            closed_counter: self.closed_count.clone(),
            captured_f32: Mutex::new(Vec::new()),
            captured_i16: Mutex::new(Vec::new()),
        });
        self.streams.lock().unwrap().push(s.clone());
        s
    }

    fn latest_stream(&self) -> Option<Arc<MockAudioStream>> {
        self.streams.lock().unwrap().last().cloned()
    }
}

impl AudioBackend for MockAudioBackend {
    fn open_playback(
        &self,
        params: &StreamParams,
        ring: Arc<SharedRing>,
    ) -> Result<Arc<dyn AudioStream>, Errno> {
        assert_eq!(params.direction, Direction::Playback);
        Ok(self.open_stream(params, ring))
    }

    fn capture_access(&self) -> Result<(), Errno> {
        match self.capture_denied.load(Ordering::SeqCst) {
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
        Ok(self.open_stream(params, ring))
    }

    fn shutdown(&self) {
        self.shutdown_count.fetch_add(1, Ordering::SeqCst);
        let streams = self.streams.lock().unwrap().clone();
        for s in streams {
            s.close();
        }
    }
}

fn temp_store_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "appine-audio-{tag}-{}-{}-{}",
        std::process::id(),
        crate::tty::wall_ns(),
        crate::vfs::new_ns_id()
    ));
    let store = Store::create(&dir).unwrap();
    dev::ensure_dev_nodes(&store).unwrap();
    store
        .mkdir(crate::vfs::store::ROOT, b"tmp", 0o1777, 0, 0)
        .unwrap();
    dir
}

fn with_audio_guest(
    uid: u32,
    gpu: bool,
    audio: Option<Arc<MockAudioBackend>>,
    run: impl FnOnce(&mut Cx<'_>, u64),
) {
    let dir = temp_store_dir("guest");
    let mut kernel = Kernel::new(crate::process::Tier::Interpreter);
    kernel.vfs = Some(Rc::new(
        Vfs::open_with_devices(&dir, gpu, audio.is_some(), false).unwrap(),
    ));
    if gpu {
        struct DummyRenderer;
        impl crate::gpu::Renderer for DummyRenderer {
            fn capset(&self) -> &[u8] {
                &[]
            }
            fn open(&self) -> Result<Arc<dyn crate::gpu::Context>, Errno> {
                Err(Errno::ENODEV)
            }
        }
        kernel.gpu = Some(Arc::new(DummyRenderer));
    }
    kernel.audio = audio.map(|b| AudioCard::new(b));
    let (proc, buf, _cpu) =
        crate::pseudo::tests::add_task(&mut kernel, 20, uid, true, b"USER=test\0");
    // Ensure enough scratch space at `buf` (allocate 1 MiB anonymous mapping for test I/O).
    let io_addr = {
        let task = kernel.tasks[&proc.pid].clone();
        let mm = task.res.borrow().mm.clone();
        let mut mm = mm.borrow_mut();
        mm.map(
            0,
            1 << 20,
            appine_engine::prot::READ | appine_engine::prot::WRITE,
            crate::mm::flags::MAP_PRIVATE | crate::mm::flags::MAP_ANONYMOUS,
            None,
            None,
        )
        .unwrap()
    };
    let _ = buf;
    let shared = Arc::new(Shared::new(kernel));
    {
        let k = shared.lock();
        let task = k.tasks[&proc.pid].clone();
        let mut state = task.state.borrow_mut();
        run(&mut Cx::new(&shared, k, &task, &mut state), io_addr);
    }
    drop(shared);
    let _ = std::fs::remove_dir_all(&dir);
}

fn open_path(cx: &mut Cx<'_>, addr: u64, path: &[u8], flags: u32) -> Result<i32, Errno> {
    fs::tests::write_cstr(cx, addr, path);
    fs::openat(cx, fs::AT_FDCWD, addr, flags, 0).map(|fd| fd as i32)
}

fn read_file_text(cx: &mut Cx<'_>, addr: u64, path: &[u8]) -> Result<String, Errno> {
    let fd = open_path(cx, addr, path, oflags::O_RDONLY)?;
    let mut buf = vec![0u8; 4096];
    let n = fs::read(cx, fd, addr + 4096, buf.len())? as usize;
    cx.read_user(UserSlice::new(addr + 4096, n), &mut buf[..n])?;
    fs::close(cx, fd)?;
    Ok(String::from_utf8_lossy(&buf[..n]).into_owned())
}

fn hw_params_any() -> [u8; 608] {
    let mut raw = [0u8; 608];
    // All mask bits set.
    for i in 0..3 {
        let base = 4 + i * 32;
        raw[base..base + 32].fill(0xff);
    }
    // All intervals [0, u32::MAX].
    for i in 0..12 {
        let base = 260 + i * 12;
        w_u32(&mut raw, base, 0);
        w_u32(&mut raw, base + 4, u32::MAX);
        w_u32(&mut raw, base + 8, 0);
    }
    w_u32(&mut raw, 512, u32::MAX); // rmask = all
    raw
}

fn set_hw_mask(raw: &mut [u8; 608], mask_idx: usize, bit: u32) {
    let base = 4 + mask_idx * 32;
    raw[base..base + 32].fill(0);
    let w = (bit / 32) as usize;
    w_u32(raw, base + w * 4, 1u32 << (bit % 32));
}

fn set_hw_interval(raw: &mut [u8; 608], iv_idx: usize, min: u32, max: u32) {
    let base = 260 + iv_idx * 12;
    w_u32(raw, base, min);
    w_u32(raw, base + 4, max);
    w_u32(raw, base + 8, 4); // integer
}

#[allow(clippy::too_many_arguments)]
fn configure_pcm(
    cx: &mut Cx<'_>,
    addr: u64,
    fd: i32,
    access: u32,
    format: SampleFormat,
    channels: u32,
    rate: u32,
    period_frames: u32,
    periods: u32,
) -> [u8; 608] {
    let mut hp = hw_params_any();
    set_hw_mask(&mut hp, HW_PARAM_ACCESS, access);
    set_hw_mask(&mut hp, HW_PARAM_FORMAT, format.alsa_format());
    set_hw_interval(&mut hp, IV_CHANNELS, channels, channels);
    set_hw_interval(&mut hp, IV_RATE, rate, rate);
    set_hw_interval(&mut hp, IV_PERIOD_SIZE, period_frames, period_frames);
    set_hw_interval(&mut hp, IV_PERIODS, periods, periods);
    cx.write_user(UserSlice::new(addr, hp.len()), &hp).unwrap();
    fs::ioctl(cx, fd, SNDRV_PCM_IOCTL_HW_PARAMS, addr).unwrap();
    cx.read_user(UserSlice::new(addr, hp.len()), &mut hp)
        .unwrap();
    hp
}

fn configure_sw_params(
    cx: &mut Cx<'_>,
    addr: u64,
    fd: i32,
    avail_min: u64,
    start_threshold: u64,
    stop_threshold: u64,
) -> u64 {
    let mut sw = [0u8; 136];
    w_u32(&mut sw, 0, 1); // tstamp_mode = ENABLE
    w_u32(&mut sw, 4, 1); // period_step = 1
    w_u64(&mut sw, 16, avail_min);
    w_u64(&mut sw, 32, start_threshold);
    w_u64(&mut sw, 40, stop_threshold);
    w_u32(&mut sw, 72, SNDRV_PCM_VERSION);
    w_u32(&mut sw, 76, tstamp_type::MONOTONIC);
    put(cx, addr, sw).unwrap();
    fs::ioctl(cx, fd, SNDRV_PCM_IOCTL_SW_PARAMS, addr).unwrap();
    let out: [u8; 136] = get(cx, addr).unwrap();
    r_u64(&out, 64) // boundary
}

fn poll_one(cx: &mut Cx<'_>, addr: u64, fd: i32, events: i16) -> i16 {
    let mut pfd = [0u8; 8];
    w_i32(&mut pfd, 0, fd);
    pfd[4..6].copy_from_slice(&events.to_le_bytes());
    put(cx, addr, pfd).unwrap();
    put(cx, addr + 16, [0u8; 16]).unwrap(); // zero timeout
    poll::ppoll(cx, addr, 1, addr + 16, 0, 0).unwrap();
    let out: [u8; 8] = get(cx, addr).unwrap();
    i16::from_le_bytes([out[6], out[7]])
}

#[test]
fn devices_proc_sys_present_only_with_audio_backend() {
    // Without audio: /dev/snd, /proc/asound, /sys/class/sound absent; manual mknod -> ENXIO.
    with_audio_guest(0, false, None, |cx, addr| {
        assert_eq!(
            open_path(cx, addr, b"/dev/snd/controlC0", oflags::O_RDWR),
            Err(Errno::ENOENT)
        );
        assert_eq!(
            open_path(cx, addr, b"/proc/asound/cards", oflags::O_RDONLY),
            Err(Errno::ENOENT)
        );
        assert_eq!(
            open_path(cx, addr, b"/sys/class/sound/card0/id", oflags::O_RDONLY),
            Err(Errno::ENOENT)
        );
        assert_eq!(
            open_path(cx, addr, b"/sys/dev/char/116:0", oflags::O_RDONLY),
            Err(Errno::ENOENT)
        );
        // Manual mknod for major 116 returns ENXIO when audio is absent.
        for (path, rdev_val) in [
            (&b"/tmp/ctl"[..], dev::ALSA_CONTROL_RDEV),
            (&b"/tmp/pcm"[..], dev::ALSA_PCM_PLAYBACK_RDEV),
            (&b"/tmp/cap"[..], dev::ALSA_PCM_CAPTURE_RDEV),
            (&b"/tmp/tmr"[..], dev::ALSA_TIMER_RDEV),
        ] {
            fs::tests::write_cstr(cx, addr, path);
            fs::mknodat(
                cx,
                fs::AT_FDCWD,
                addr,
                crate::vfs::store::mode::S_IFCHR | 0o666,
                rdev_val,
            )
            .unwrap();
            assert_eq!(open_path(cx, addr, path, oflags::O_RDWR), Err(Errno::ENXIO));
        }
    });

    // With audio + GPU as unprivileged UID 1000: all nodes accessible and deduplicated.
    let mock = MockAudioBackend::new();
    with_audio_guest(1000, true, Some(mock), |cx, addr| {
        // Unprivileged UID 1000 can open all four /dev/snd/* devices (0666).
        for path in [
            &b"/dev/snd/controlC0"[..],
            &b"/dev/snd/pcmC0D0p"[..],
            &b"/dev/snd/pcmC0D0c"[..],
            &b"/dev/snd/timer"[..],
        ] {
            let fd = open_path(cx, addr, path, oflags::O_RDWR).unwrap();
            fs::close(cx, fd).unwrap();
        }

        // /proc/asound/*
        assert!(
            read_file_text(cx, addr, b"/proc/asound/version")
                .unwrap()
                .contains("k6.12.0")
        );
        let cards = read_file_text(cx, addr, b"/proc/asound/cards").unwrap();
        assert!(cards.contains("Appine Virtual Audio"));
        let devices = read_file_text(cx, addr, b"/proc/asound/devices").unwrap();
        assert!(devices.contains("control") && devices.contains("digital audio playback"));
        assert!(devices.contains(" 24: [ 0- 0]: digital audio capture\n"));
        assert_eq!(
            read_file_text(cx, addr, b"/proc/asound/pcm").unwrap(),
            "00-00: Appine PCM : Appine PCM : playback 16 : capture 16\n"
        );
        assert!(
            read_file_text(cx, addr, b"/proc/asound/timers")
                .unwrap()
                .contains("system timer")
        );
        assert_eq!(
            read_file_text(cx, addr, b"/proc/asound/Appine/id").unwrap(),
            "Appine\n"
        );
        assert!(
            read_file_text(cx, addr, b"/proc/asound/card0/pcm0p/info")
                .unwrap()
                .contains("subdevices_avail: 16")
        );
        assert_eq!(
            read_file_text(cx, addr, b"/proc/asound/card0/pcm0p/sub0/status").unwrap(),
            "closed\n"
        );
        let cap_info = read_file_text(cx, addr, b"/proc/asound/card0/pcm0c/info").unwrap();
        assert!(
            cap_info.contains("stream: CAPTURE\n") && cap_info.contains("subdevices_avail: 16")
        );
        assert!(
            read_file_text(cx, addr, b"/proc/asound/card0/pcm0c/sub15/info")
                .unwrap()
                .contains("stream: CAPTURE\n")
        );
        assert_eq!(
            read_file_text(cx, addr, b"/proc/asound/card0/pcm0c/sub0/status").unwrap(),
            "closed\n"
        );
        assert_eq!(
            open_path(
                cx,
                addr,
                b"/proc/asound/card0/pcm0c/sub16/info",
                oflags::O_RDONLY
            ),
            Err(Errno::ENOENT)
        );

        // /sys/class/sound/* and /sys/dev/char/116:*
        assert_eq!(
            read_file_text(cx, addr, b"/sys/class/sound/card0/id").unwrap(),
            "Appine\n"
        );
        assert_eq!(
            read_file_text(cx, addr, b"/sys/class/sound/card0/number").unwrap(),
            "0\n"
        );
        assert_eq!(
            read_file_text(cx, addr, b"/sys/dev/char/116:0/dev").unwrap(),
            "116:0\n"
        );
        assert_eq!(
            read_file_text(cx, addr, b"/sys/dev/char/116:16/dev").unwrap(),
            "116:16\n"
        );
        assert_eq!(
            read_file_text(cx, addr, b"/sys/dev/char/116:33/dev").unwrap(),
            "116:33\n"
        );
        assert_eq!(
            read_file_text(cx, addr, b"/sys/class/sound/pcmC0D0c/dev").unwrap(),
            "116:24\n"
        );
        assert_eq!(
            read_file_text(cx, addr, b"/sys/dev/char/116:24/uevent").unwrap(),
            "MAJOR=116\nMINOR=24\nDEVNAME=snd/pcmC0D0c\n"
        );

        // Ensure /sys/dev/char and /sys have no duplicate entries when GPU + audio coexist.
        let sys_fd = open_path(cx, addr, b"/sys", oflags::O_RDONLY | oflags::O_DIRECTORY).unwrap();
        let mut names = Vec::new();
        loop {
            let n = fs::getdents64(cx, sys_fd, addr + 4096, 4096).unwrap() as usize;
            if n == 0 {
                break;
            }
            let mut buf = vec![0u8; n];
            cx.read_user(UserSlice::new(addr + 4096, n), &mut buf)
                .unwrap();
            let mut off = 0;
            while off < n {
                let reclen = u16::from_le_bytes([buf[off + 16], buf[off + 17]]) as usize;
                let raw = cstr_bytes(&buf[off + 19..off + reclen]);
                names.push(raw.to_vec());
                off += reclen;
            }
        }
        fs::close(cx, sys_fd).unwrap();
        assert_eq!(names.iter().filter(|n| n.as_slice() == b"bus").count(), 1);
        assert_eq!(names.iter().filter(|n| n.as_slice() == b"dev").count(), 1);
    });
}

#[test]
fn control_mixer_tlv_chmap_and_events_across_two_fds() {
    let mock = MockAudioBackend::new();
    with_audio_guest(1000, false, Some(mock), |cx, addr| {
        let ctl1 = open_path(cx, addr, b"/dev/snd/controlC0", oflags::O_RDWR).unwrap();
        let ctl2 = open_path(
            cx,
            addr,
            b"/dev/snd/controlC0",
            oflags::O_RDWR | oflags::O_NONBLOCK,
        )
        .unwrap();

        // PVERSION & CARD_INFO
        fs::ioctl(cx, ctl1, SNDRV_CTL_IOCTL_PVERSION, addr).unwrap();
        assert_eq!(
            u32::from_le_bytes(get(cx, addr).unwrap()),
            SNDRV_CTL_VERSION
        );

        fs::ioctl(cx, ctl1, SNDRV_CTL_IOCTL_CARD_INFO, addr).unwrap();
        let ci: [u8; 376] = get(cx, addr).unwrap();
        assert_eq!(r_i32(&ci, 0), 0);
        assert_eq!(cstr_bytes(&ci[8..24]), b"Appine");
        assert_eq!(cstr_bytes(&ci[40..72]), b"Appine Virtual Audio");
        assert_eq!(cstr_bytes(&ci[168..248]), b"Appine Mixer");

        // PCM_NEXT_DEVICE & PCM_INFO
        put(cx, addr, (-1i32).to_le_bytes()).unwrap();
        fs::ioctl(cx, ctl1, SNDRV_CTL_IOCTL_PCM_NEXT_DEVICE, addr).unwrap();
        assert_eq!(i32::from_le_bytes(get(cx, addr).unwrap()), 0);
        fs::ioctl(cx, ctl1, SNDRV_CTL_IOCTL_PCM_NEXT_DEVICE, addr).unwrap();
        assert_eq!(i32::from_le_bytes(get(cx, addr).unwrap()), -1);

        let mut pi = [0u8; 288];
        w_u32(&mut pi, 8, SNDRV_PCM_STREAM_PLAYBACK);
        put(cx, addr, pi).unwrap();
        fs::ioctl(cx, ctl1, SNDRV_CTL_IOCTL_PCM_INFO, addr).unwrap();
        let pi: [u8; 288] = get(cx, addr).unwrap();
        assert_eq!(r_u32(&pi, 200), 16);
        assert_eq!(r_u32(&pi, 204), 16);

        // Capture stream answers with its own direction; unknown streams return ENOENT.
        let mut cap = [0u8; 288];
        w_u32(&mut cap, 8, SNDRV_PCM_STREAM_CAPTURE);
        put(cx, addr, cap).unwrap();
        fs::ioctl(cx, ctl1, SNDRV_CTL_IOCTL_PCM_INFO, addr).unwrap();
        let cap: [u8; 288] = get(cx, addr).unwrap();
        assert_eq!(r_u32(&cap, 8), SNDRV_PCM_STREAM_CAPTURE);
        assert_eq!(r_u32(&cap, 200), MAX_CAPTURE_SUBSTREAMS as u32);
        let mut bad = [0u8; 288];
        w_u32(&mut bad, 8, 2);
        put(cx, addr, bad).unwrap();
        assert_eq!(
            fs::ioctl(cx, ctl1, SNDRV_CTL_IOCTL_PCM_INFO, addr),
            Err(Errno::ENOENT)
        );

        // ELEM_LIST
        let pids_addr = addr + 256;
        let mut list = [0u8; 80];
        w_u32(&mut list, 4, 8); // space = 8
        w_u64(&mut list, 16, pids_addr);
        put(cx, addr, list).unwrap();
        fs::ioctl(cx, ctl1, SNDRV_CTL_IOCTL_ELEM_LIST, addr).unwrap();
        let list: [u8; 80] = get(cx, addr).unwrap();
        assert_eq!(r_u32(&list, 8), 3);
        assert_eq!(r_u32(&list, 12), 3);
        let mut ids = [0u8; 3 * 64];
        cx.read_user(UserSlice::new(pids_addr, ids.len()), &mut ids)
            .unwrap();
        assert_eq!(cstr_bytes(&ids[16..60]), b"Master Playback Volume");
        assert_eq!(
            cstr_bytes(&ids[64 + 16..64 + 60]),
            b"Master Playback Switch"
        );
        assert_eq!(
            cstr_bytes(&ids[128 + 16..128 + 60]),
            b"Playback Channel Map"
        );

        // TLV_READ: Master Playback Volume dB minmax mute (-6000..0 cB)
        let mut tlv = [0u8; 64];
        w_u32(&mut tlv, 0, 1);
        w_u32(&mut tlv, 4, 56);
        put(cx, addr, tlv).unwrap();
        fs::ioctl(cx, ctl1, SNDRV_CTL_IOCTL_TLV_READ, addr).unwrap();
        let tlv: [u8; 64] = get(cx, addr).unwrap();
        assert_eq!(r_u32(&tlv, 4), 16);
        assert_eq!(r_u32(&tlv, 8), SNDRV_CTL_TLVT_DB_MINMAX_MUTE);
        assert_eq!(r_u32(&tlv, 12), 8);
        assert_eq!(r_i32(&tlv, 16), -6000);
        assert_eq!(r_i32(&tlv, 20), 0);

        // TLV_READ: Playback Channel Map container
        let mut tlv = [0u8; 64];
        w_u32(&mut tlv, 0, 3);
        w_u32(&mut tlv, 4, 56);
        put(cx, addr, tlv).unwrap();
        fs::ioctl(cx, ctl1, SNDRV_CTL_IOCTL_TLV_READ, addr).unwrap();
        let tlv: [u8; 64] = get(cx, addr).unwrap();
        assert_eq!(r_u32(&tlv, 4), 36);
        assert_eq!(r_u32(&tlv, 8), SNDRV_CTL_TLVT_CONTAINER);
        assert_eq!(r_u32(&tlv, 16), SNDRV_CTL_TLVT_CHMAP_FIXED);
        assert_eq!(r_u32(&tlv, 24), SNDRV_CHMAP_MONO);
        assert_eq!(r_u32(&tlv, 36), SNDRV_CHMAP_FL);
        assert_eq!(r_u32(&tlv, 40), SNDRV_CHMAP_FR);

        // Subscribe events on ctl2; verify poll & read delivery when ctl1 mutates mixer.
        put(cx, addr, 1i32.to_le_bytes()).unwrap();
        fs::ioctl(cx, ctl2, SNDRV_CTL_IOCTL_SUBSCRIBE_EVENTS, addr).unwrap();
        assert_eq!(i32::from_le_bytes(get(cx, addr).unwrap()), 1);
        assert_eq!(poll_one(cx, addr, ctl2, POLLIN), 0);
        assert_eq!(fs::read(cx, ctl2, addr + 256, 72), Err(Errno::EAGAIN));

        // Write Master Playback Volume = 50 on ctl1 (lookup by name, numid = 0).
        let mut val = vec![0u8; 1224];
        w_u32(&mut val, 4, SNDRV_CTL_ELEM_IFACE_MIXER);
        w_cstr(&mut val[16..60], b"Master Playback Volume");
        w_i64(&mut val, 72, 50);
        cx.write_user(UserSlice::new(addr, val.len()), &val)
            .unwrap();
        fs::ioctl(cx, ctl1, SNDRV_CTL_IOCTL_ELEM_WRITE, addr).unwrap();

        // Write Master Playback Switch = 0 on ctl1.
        val.fill(0);
        w_u32(&mut val, 0, 2);
        w_i64(&mut val, 72, 0);
        cx.write_user(UserSlice::new(addr, val.len()), &val)
            .unwrap();
        fs::ioctl(cx, ctl1, SNDRV_CTL_IOCTL_ELEM_WRITE, addr).unwrap();

        // Out-of-range volume/switch and read-only chmap reject cleanly.
        val.fill(0);
        w_u32(&mut val, 0, 1);
        w_i64(&mut val, 72, 101);
        cx.write_user(UserSlice::new(addr, val.len()), &val)
            .unwrap();
        assert_eq!(
            fs::ioctl(cx, ctl1, SNDRV_CTL_IOCTL_ELEM_WRITE, addr),
            Err(Errno::EINVAL)
        );
        for bad_bool in [-1i64, 2] {
            val.fill(0);
            w_u32(&mut val, 0, 2);
            w_i64(&mut val, 72, bad_bool);
            cx.write_user(UserSlice::new(addr, val.len()), &val)
                .unwrap();
            assert_eq!(
                fs::ioctl(cx, ctl1, SNDRV_CTL_IOCTL_ELEM_WRITE, addr),
                Err(Errno::EINVAL)
            );
        }
        val.fill(0);
        w_u32(&mut val, 0, 3);
        cx.write_user(UserSlice::new(addr, val.len()), &val)
            .unwrap();
        assert_eq!(
            fs::ioctl(cx, ctl1, SNDRV_CTL_IOCTL_ELEM_WRITE, addr),
            Err(Errno::EPERM)
        );

        // ctl2 is now readable and receives both 72-byte snd_ctl_event records.
        assert_eq!(
            poll_one(cx, addr, ctl2, POLLIN | POLLRDNORM),
            POLLIN | POLLRDNORM
        );
        let n = fs::read(cx, ctl2, addr + 2048, 256).unwrap() as usize;
        assert_eq!(n, 144);
        let mut evs = [0u8; 144];
        cx.read_user(UserSlice::new(addr + 2048, 144), &mut evs)
            .unwrap();
        assert_eq!(r_u32(&evs, 0), SNDRV_CTL_EVENT_ELEM);
        assert_eq!(r_u32(&evs, 4), SNDRV_CTL_EVENT_MASK_VALUE);
        assert_eq!(r_u32(&evs, 8), 1);
        assert_eq!(cstr_bytes(&evs[24..68]), b"Master Playback Volume");
        assert_eq!(r_u32(&evs, 72 + 8), 2);
        assert_eq!(
            cstr_bytes(&evs[72 + 24..72 + 68]),
            b"Master Playback Switch"
        );
        assert_eq!(poll_one(cx, addr, ctl2, POLLIN), 0);

        fs::close(cx, ctl1).unwrap();
        fs::close(cx, ctl2).unwrap();
    });
}

#[test]
fn pcm_hw_refine_convergence_and_latency_hint() {
    let mock = MockAudioBackend::new();
    with_audio_guest(1000, false, Some(mock.clone()), |cx, addr| {
        let fd = open_path(cx, addr, b"/dev/snd/pcmC0D0p", oflags::O_RDWR).unwrap();

        // Full open space converges to hardware bounds.
        let mut hp = hw_params_any();
        cx.write_user(UserSlice::new(addr, hp.len()), &hp).unwrap();
        fs::ioctl(cx, fd, SNDRV_PCM_IOCTL_HW_REFINE, addr).unwrap();
        cx.read_user(UserSlice::new(addr, hp.len()), &mut hp)
            .unwrap();
        assert_eq!(r_u32(&hp, 512), 0); // rmask cleared
        assert_ne!(r_u32(&hp, 516), 0); // cmask nonzero
        assert_eq!(r_u32(&hp, 520), PCM_INFO_FLAGS);
        let ch_iv = SndInterval::read(&hp, IV_CHANNELS);
        assert_eq!((ch_iv.min, ch_iv.max), (1, 2));
        let rate_iv = SndInterval::read(&hp, IV_RATE);
        assert_eq!((rate_iv.min, rate_iv.max), (8_000, 192_000));

        // Invalid channel count rejected.
        let mut bad = hw_params_any();
        set_hw_interval(&mut bad, IV_CHANNELS, 8, 8);
        cx.write_user(UserSlice::new(addr, bad.len()), &bad)
            .unwrap();
        assert_eq!(
            fs::ioctl(cx, fd, SNDRV_PCM_IOCTL_HW_REFINE, addr),
            Err(Errno::EINVAL)
        );

        // Short period (<= 10 ms: 240 frames @ 48 kHz = 5 ms) selects LowLatency.
        configure_pcm(
            cx,
            addr,
            fd,
            SNDRV_PCM_ACCESS_RW_INTERLEAVED,
            SampleFormat::S16Le,
            2,
            48_000,
            240,
            4,
        );
        fs::ioctl(cx, fd, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();
        assert_eq!(
            mock.latest_stream().unwrap().params.latency,
            LatencyHint::LowLatency
        );

        // Long period (> 10 ms: 1024 frames @ 48 kHz ≈ 21.3 ms) selects Default.
        fs::ioctl(cx, fd, SNDRV_PCM_IOCTL_DROP, 0).unwrap();
        configure_pcm(
            cx,
            addr,
            fd,
            SNDRV_PCM_ACCESS_RW_INTERLEAVED,
            SampleFormat::FloatLe,
            1,
            48_000,
            1024,
            4,
        );
        fs::ioctl(cx, fd, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();
        assert_eq!(
            mock.latest_stream().unwrap().params.latency,
            LatencyHint::Default
        );

        // Unpinned HW_PARAMS picks a smooth ~20 ms default period (LatencyHint::Default).
        fs::ioctl(cx, fd, SNDRV_PCM_IOCTL_DROP, 0).unwrap();
        let unpinned = hw_params_any();
        cx.write_user(UserSlice::new(addr, unpinned.len()), &unpinned)
            .unwrap();
        fs::ioctl(cx, fd, SNDRV_PCM_IOCTL_HW_PARAMS, addr).unwrap();
        fs::ioctl(cx, fd, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();
        let p = mock.latest_stream().unwrap().params;
        assert_eq!(p.rate, 48_000);
        assert!(p.period_frames >= 960);
        assert_eq!(p.latency, LatencyHint::Default);

        fs::close(cx, fd).unwrap();
    });
}

#[test]
fn pcm_all_six_formats_sine_wave_and_master_gain_fidelity() {
    let mock = MockAudioBackend::new();
    with_audio_guest(1000, false, Some(mock.clone()), |cx, addr| {
        let ctl = open_path(cx, addr, b"/dev/snd/controlC0", oflags::O_RDWR).unwrap();
        let frames = 256usize;
        let rate = 48_000u32;
        let channels = 2u32;

        // Reference stereo sine wave in [-0.75, 0.75].
        let mut expected = Vec::with_capacity(frames * 2);
        for i in 0..frames {
            let phase = 2.0 * std::f32::consts::PI * 440.0 * (i as f32) / (rate as f32);
            expected.push(0.75 * phase.sin());
            expected.push(-0.5 * phase.cos());
        }

        let formats = [
            (SampleFormat::U8, 0.02f32),
            (SampleFormat::S16Le, 0.001f32),
            (SampleFormat::S24Le, 0.0001f32),
            (SampleFormat::S24_3Le, 0.0001f32),
            (SampleFormat::S32Le, 0.0001f32),
            (SampleFormat::FloatLe, 0.0001f32),
        ];

        for (fmt, tol) in formats {
            let pcm = open_path(cx, addr, b"/dev/snd/pcmC0D0p", oflags::O_RDWR).unwrap();
            configure_pcm(
                cx,
                addr,
                pcm,
                SNDRV_PCM_ACCESS_RW_INTERLEAVED,
                fmt,
                channels,
                rate,
                256,
                4,
            );
            configure_sw_params(cx, addr, pcm, 256, 256, 1024);
            fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();

            // Encode samples into the format's byte representation.
            let mut raw_bytes = Vec::new();
            for &s in &expected {
                match fmt {
                    SampleFormat::U8 => {
                        let v = ((s * 128.0).round() as i32 + 128).clamp(0, 255) as u8;
                        raw_bytes.push(v);
                    }
                    SampleFormat::S16Le => {
                        let v = (s * 32768.0).round().clamp(-32768.0, 32767.0) as i16;
                        raw_bytes.extend_from_slice(&v.to_le_bytes());
                    }
                    SampleFormat::S24Le => {
                        let v = (s * 8388608.0).round().clamp(-8388608.0, 8388607.0) as i32;
                        raw_bytes.extend_from_slice(&(v & 0x00ff_ffff).to_le_bytes());
                    }
                    SampleFormat::S24_3Le => {
                        let v = (s * 8388608.0).round().clamp(-8388608.0, 8388607.0) as i32;
                        let b = v.to_le_bytes();
                        raw_bytes.extend_from_slice(&b[..3]);
                    }
                    SampleFormat::S32Le => {
                        let v = (s as f64 * 2147483648.0)
                            .round()
                            .clamp(-2147483648.0, 2147483647.0)
                            as i32;
                        raw_bytes.extend_from_slice(&v.to_le_bytes());
                    }
                    SampleFormat::FloatLe => {
                        raw_bytes.extend_from_slice(&s.to_le_bytes());
                    }
                }
            }

            let data_addr = addr + 4096;
            cx.write_user(UserSlice::new(data_addr, raw_bytes.len()), &raw_bytes)
                .unwrap();
            let mut xferi = [0u8; 24];
            w_u64(&mut xferi, 8, data_addr);
            w_u64(&mut xferi, 16, frames as u64);
            put(cx, addr, xferi).unwrap();
            fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_WRITEI_FRAMES, addr).unwrap();
            let out_xferi: [u8; 24] = get(cx, addr).unwrap();
            assert_eq!(r_i64(&out_xferi, 0), frames as i64);

            let stream = mock.latest_stream().unwrap();
            assert!(stream.started.load(Ordering::SeqCst));
            let (rendered, status) = stream.step_f32(frames, 64);
            assert_eq!(status, RenderStatus::Continue);
            for (i, (&got, &want)) in rendered.iter().zip(expected.iter()).enumerate() {
                assert!(
                    (got - want).abs() <= tol,
                    "format {:?} sample {i}: got {got}, want {want}",
                    fmt
                );
            }
            fs::close(cx, pcm).unwrap();
        }

        // Verify Master Volume scaling (50 -> -30 dB ≈ 0.03162) and Mute (0.0) + write(2) + i16 fallback.
        let pcm = open_path(cx, addr, b"/dev/snd/pcmC0D0p", oflags::O_RDWR).unwrap();
        configure_pcm(
            cx,
            addr,
            pcm,
            SNDRV_PCM_ACCESS_RW_INTERLEAVED,
            SampleFormat::FloatLe,
            1,
            48_000,
            128,
            4,
        );
        configure_sw_params(cx, addr, pcm, 128, 128, 512);
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();

        // Set Master Playback Volume = 50.
        let mut val = vec![0u8; 1224];
        w_u32(&mut val, 0, 1);
        w_i64(&mut val, 72, 50);
        cx.write_user(UserSlice::new(addr, val.len()), &val)
            .unwrap();
        fs::ioctl(cx, ctl, SNDRV_CTL_IOCTL_ELEM_WRITE, addr).unwrap();

        let ones: Vec<u8> = std::iter::repeat_n(1.0f32, 256)
            .flat_map(f32::to_le_bytes)
            .collect();
        cx.write_user(UserSlice::new(addr + 4096, ones.len()), &ones)
            .unwrap();
        assert_eq!(
            fs::write(cx, pcm, addr + 4096, ones.len()).unwrap() as usize,
            ones.len()
        );

        let stream = mock.latest_stream().unwrap();
        let (scaled, _) = stream.step_f32(128, 0);
        let want_gain = AudioCard::compute_gain(50, true);
        assert!((scaled[0] - want_gain).abs() < 1e-4);

        // Mute via Master Playback Switch = 0 -> immediate zero output (even on i16 fallback).
        val.fill(0);
        w_u32(&mut val, 0, 2);
        w_i64(&mut val, 72, 0);
        cx.write_user(UserSlice::new(addr, val.len()), &val)
            .unwrap();
        fs::ioctl(cx, ctl, SNDRV_CTL_IOCTL_ELEM_WRITE, addr).unwrap();

        let (muted_i16, _) = stream.step_i16(128, 0);
        assert!(muted_i16.iter().all(|&s| s == 0));

        fs::close(cx, pcm).unwrap();
        fs::close(cx, ctl).unwrap();
    });
}

#[test]
fn pcm_mmap_interleaved_sync_ptr_and_pollout_epoll() {
    let mock = MockAudioBackend::new();
    with_audio_guest(1000, false, Some(mock.clone()), |cx, addr| {
        let pcm = open_path(cx, addr, b"/dev/snd/pcmC0D0p", oflags::O_RDWR).unwrap();
        configure_pcm(
            cx,
            addr,
            pcm,
            SNDRV_PCM_ACCESS_MMAP_INTERLEAVED,
            SampleFormat::S16Le,
            2,
            48_000,
            256,
            4, // buffer = 1024 frames = 4096 bytes
        );
        configure_sw_params(cx, addr, pcm, 256, 512, 1024);
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();

        // CHANNEL_INFO
        let mut ch = [0u8; 24];
        w_u32(&mut ch, 0, 1);
        put(cx, addr, ch).unwrap();
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_CHANNEL_INFO, addr).unwrap();
        let ch: [u8; 24] = get(cx, addr).unwrap();
        assert_eq!(r_u64(&ch, 8), 0);
        assert_eq!(r_u32(&ch, 16), 16);
        assert_eq!(r_u32(&ch, 20), 32);

        // Status/control mmap must return ENXIO so alsa-lib uses SYNC_PTR.
        assert_eq!(
            mem::mmap(
                cx,
                0,
                4096,
                appine_engine::prot::READ,
                crate::mm::flags::MAP_SHARED,
                pcm,
                SNDRV_PCM_MMAP_OFFSET_STATUS,
            ),
            Err(Errno::ENXIO)
        );
        assert_eq!(
            mem::mmap(
                cx,
                0,
                4096,
                appine_engine::prot::READ | appine_engine::prot::WRITE,
                crate::mm::flags::MAP_SHARED,
                pcm,
                SNDRV_PCM_MMAP_OFFSET_CONTROL,
            ),
            Err(Errno::ENXIO)
        );

        // Data ring mmap at offset 0 succeeds.
        let ring_va = mem::mmap(
            cx,
            0,
            4096,
            appine_engine::prot::READ | appine_engine::prot::WRITE,
            crate::mm::flags::MAP_SHARED,
            pcm,
            SNDRV_PCM_MMAP_OFFSET_DATA,
        )
        .unwrap();

        // Write 1024 stereo S16_LE frames (full buffer) directly into mmapped ring.
        let mut pcm_bytes = Vec::with_capacity(4096);
        for _ in 0..1024 {
            pcm_bytes.extend_from_slice(&16384i16.to_le_bytes()); // L = 0.5
            pcm_bytes.extend_from_slice(&(-16384i16).to_le_bytes()); // R = -0.5
        }
        cx.write_user(UserSlice::new(ring_va, pcm_bytes.len()), &pcm_bytes)
            .unwrap();

        // Advance appl_ptr to 1024 via SYNC_PTR (APPL flag CLEAR => set appl_ptr).
        let mut sp = [0u8; 136];
        w_u32(&mut sp, 0, SNDRV_PCM_SYNC_PTR_AVAIL_MIN); // keep avail_min, SET appl_ptr
        w_u64(&mut sp, 72, 1024);
        put(cx, addr, sp).unwrap();
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_SYNC_PTR, addr).unwrap();
        let sp: [u8; 136] = get(cx, addr).unwrap();
        assert_eq!(r_u32(&sp, 8), pcm_state::RUNNING); // auto-started!
        assert_eq!(r_u64(&sp, 72), 1024);
        assert_eq!(r_u64(&sp, 80), 256);

        // Buffer is full (avail == 0 < avail_min 256): POLLOUT must be 0.
        assert_eq!(poll_one(cx, addr, pcm, POLLOUT | POLLIN), 0);

        // Register on epoll (level-triggered + verify never reports POLLIN).
        let ep = poll::epoll_create1(cx, 0).unwrap() as i32;
        let mut ev = [0u8; 16];
        w_u32(&mut ev, 0, (POLLIN | POLLOUT) as u32);
        w_u64(&mut ev, 8, 0xfeed);
        put(cx, addr, ev).unwrap();
        poll::epoll_ctl(cx, ep, 1, pcm, addr).unwrap();
        assert_eq!(
            poll::epoll_pwait(cx, ep, addr + 256, 4, Some(std::time::Instant::now()), 0, 0)
                .unwrap(),
            0
        );

        // Mock backend consumes 512 frames -> samples match & POLLOUT wakes!
        let stream = mock.latest_stream().unwrap();
        let (out, status) = stream.step_f32(512, 0);
        assert_eq!(status, RenderStatus::Continue);
        assert!((out[0] - 0.5).abs() < 1e-3);
        assert!((out[1] + 0.5).abs() < 1e-3);

        assert_eq!(
            poll_one(cx, addr, pcm, POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM),
            POLLOUT | POLLWRNORM
        );
        assert_eq!(
            poll::epoll_pwait(cx, ep, addr + 256, 4, Some(std::time::Instant::now()), 0, 0)
                .unwrap(),
            1
        );
        let out_ev: [u8; 16] = get(cx, addr + 256).unwrap();
        assert_eq!(r_u32(&out_ev, 0), POLLOUT as u32);
        assert_eq!(r_u64(&out_ev, 8), 0xfeed);

        // Edge-triggered EPOLLET fires once, goes quiet until next host wakeup, then fires again.
        let ep_et = poll::epoll_create1(cx, 0).unwrap() as i32;
        let mut ev_et = [0u8; 16];
        w_u32(&mut ev_et, 0, (POLLOUT as u32) | (1u32 << 31)); // EPOLLET
        w_u64(&mut ev_et, 8, 0xbeef);
        put(cx, addr, ev_et).unwrap();
        poll::epoll_ctl(cx, ep_et, 1, pcm, addr).unwrap();
        assert_eq!(
            poll::epoll_pwait(
                cx,
                ep_et,
                addr + 256,
                4,
                Some(std::time::Instant::now()),
                0,
                0
            )
            .unwrap(),
            1
        );
        assert_eq!(
            poll::epoll_pwait(
                cx,
                ep_et,
                addr + 256,
                4,
                Some(std::time::Instant::now()),
                0,
                0
            )
            .unwrap(),
            0
        );
        let _ = stream.step_f32(256, 0);
        assert_eq!(
            poll::epoll_pwait(
                cx,
                ep_et,
                addr + 256,
                4,
                Some(std::time::Instant::now()),
                0,
                0
            )
            .unwrap(),
            1
        );
        fs::close(cx, ep_et).unwrap();

        // SYNC_PTR with APPL flag SET reads back hw_ptr == 768 (512 + 256) and appl_ptr == 1024.
        let mut sp = [0u8; 136];
        w_u32(
            &mut sp,
            0,
            SNDRV_PCM_SYNC_PTR_HWSYNC | SNDRV_PCM_SYNC_PTR_APPL | SNDRV_PCM_SYNC_PTR_AVAIL_MIN,
        );
        put(cx, addr, sp).unwrap();
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_SYNC_PTR, addr).unwrap();
        let sp: [u8; 136] = get(cx, addr).unwrap();
        assert_eq!(r_u64(&sp, 16), 768);
        assert_eq!(r_u64(&sp, 72), 1024);

        fs::close(cx, ep).unwrap();
        mem::munmap(cx, ring_va, 4096).unwrap();
        fs::close(cx, pcm).unwrap();
    });
}

#[test]
fn pcm_pause_drop_xrun_freewheel_rewind_forward_and_drain() {
    let mock = MockAudioBackend::new();
    with_audio_guest(1000, false, Some(mock.clone()), |cx, addr| {
        let pcm = open_path(cx, addr, b"/dev/snd/pcmC0D0p", oflags::O_RDWR).unwrap();
        configure_pcm(
            cx,
            addr,
            pcm,
            SNDRV_PCM_ACCESS_RW_INTERLEAVED,
            SampleFormat::S16Le,
            1,
            48_000,
            128,
            4, // buffer = 512 frames
        );
        let boundary = configure_sw_params(cx, addr, pcm, 128, 128, 512);
        assert!(boundary >= 512 && boundary.is_multiple_of(512));
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();

        // Write 256 frames -> auto-starts RUNNING.
        let zeros = vec![0u8; 256 * 2];
        cx.write_user(UserSlice::new(addr + 4096, zeros.len()), &zeros)
            .unwrap();
        assert_eq!(fs::write(cx, pcm, addr + 4096, zeros.len()).unwrap(), 512);

        let stream = mock.latest_stream().unwrap();

        // PAUSE(1) and PAUSE(0) preserve pointers and mute POLLOUT while paused.
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PAUSE, 1).unwrap();
        assert!(stream.paused.load(Ordering::SeqCst));
        assert_eq!(poll_one(cx, addr, pcm, POLLOUT), 0);
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PAUSE, 0).unwrap();
        assert!(!stream.paused.load(Ordering::SeqCst));
        assert_eq!(
            poll_one(cx, addr, pcm, POLLOUT | POLLWRNORM),
            POLLOUT | POLLWRNORM
        );

        // Trigger XRUN by consuming more than buffered (256 buffered, ask for 300).
        let (_, st) = stream.step_f32(300, 0);
        assert_eq!(st, RenderStatus::Stop);
        assert_eq!(
            poll_one(cx, addr, pcm, POLLOUT | POLLWRNORM),
            POLLOUT | POLLWRNORM | POLLERR
        );
        assert_eq!(fs::write(cx, pcm, addr + 4096, 256), Err(Errno::EPIPE));
        assert_eq!(
            fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_HWSYNC, 0),
            Err(Errno::EPIPE)
        );

        // Recover via PREPARE and test freewheeling (stop_threshold == boundary) + REWIND/FORWARD.
        configure_sw_params(cx, addr, pcm, 128, 128, boundary);
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();
        assert_eq!(fs::write(cx, pcm, addr + 4096, 512).unwrap(), 512); // 256 frames

        // Rewind 100 frames (appl_ptr 256 -> 156).
        put(cx, addr, 100u64.to_le_bytes()).unwrap();
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_REWIND, addr).unwrap();
        assert_eq!(u64::from_le_bytes(get(cx, addr).unwrap()), 100);

        // Forward 50 frames (appl_ptr 156 -> 206).
        put(cx, addr, 50u64.to_le_bytes()).unwrap();
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_FORWARD, addr).unwrap();
        assert_eq!(u64::from_le_bytes(get(cx, addr).unwrap()), 50);

        // Consume 300 frames (> 206 buffered): in freewheeling mode it stays RUNNING and hw_ptr == 300.
        let (_, st) = stream.step_f32(300, 0);
        assert_eq!(st, RenderStatus::Continue);
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_STATUS, addr).unwrap();
        let status_buf: [u8; 152] = get(cx, addr).unwrap();
        assert_eq!(r_u32(&status_buf, 0), pcm_state::RUNNING);
        assert_eq!(r_u64(&status_buf, 48), 300);

        // DROP resets stream to SETUP.
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_DROP, 0).unwrap();
        assert!(stream.stopped.load(Ordering::SeqCst));
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_STATUS, addr).unwrap();
        let status_buf: [u8; 152] = get(cx, addr).unwrap();
        assert_eq!(r_u32(&status_buf, 0), pcm_state::SETUP);

        // Blocking DRAIN finishes cleanly once background consumer drains buffered frames.
        configure_sw_params(cx, addr, pcm, 128, 128, 512);
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();
        assert_eq!(fs::write(cx, pcm, addr + 4096, 512).unwrap(), 512); // 256 frames
        let drain_stream = mock.latest_stream().unwrap();
        let feeder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(15));
            let _ = drain_stream.step_f32(128, 0);
            std::thread::sleep(Duration::from_millis(15));
            let (_, st) = drain_stream.step_f32(128, 0);
            assert_eq!(st, RenderStatus::Stop);
        });
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_DRAIN, 0).unwrap();
        feeder.join().unwrap();
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_STATUS, addr).unwrap();
        let status_buf: [u8; 152] = get(cx, addr).unwrap();
        assert_eq!(r_u32(&status_buf, 0), pcm_state::SETUP);

        fs::close(cx, pcm).unwrap();
    });
}

#[test]
fn pcm_sixteen_concurrent_substreams_and_17th_ebusy() {
    let mock = MockAudioBackend::new();
    with_audio_guest(1000, false, Some(mock), |cx, addr| {
        let mut fds = Vec::new();
        for _ in 0..MAX_PLAYBACK_SUBSTREAMS {
            fds.push(open_path(cx, addr, b"/dev/snd/pcmC0D0p", oflags::O_RDWR).unwrap());
        }
        assert_eq!(
            open_path(cx, addr, b"/dev/snd/pcmC0D0p", oflags::O_RDWR),
            Err(Errno::EBUSY)
        );
        assert_eq!(
            open_path(
                cx,
                addr,
                b"/dev/snd/pcmC0D0p",
                oflags::O_RDWR | oflags::O_NONBLOCK
            ),
            Err(Errno::EAGAIN)
        );
        assert!(
            read_file_text(cx, addr, b"/proc/asound/card0/pcm0p/info")
                .unwrap()
                .contains("subdevices_avail: 0")
        );
        fs::close(cx, fds.pop().unwrap()).unwrap();
        assert!(
            read_file_text(cx, addr, b"/proc/asound/card0/pcm0p/info")
                .unwrap()
                .contains("subdevices_avail: 1")
        );
        let reopened = open_path(cx, addr, b"/dev/snd/pcmC0D0p", oflags::O_RDWR).unwrap();
        fds.push(reopened);
        for fd in fds {
            fs::close(cx, fd).unwrap();
        }
    });
}

#[test]
fn pcm_fork_mmap_lifetime_and_machine_shutdown_zero_leaks() {
    let mock = MockAudioBackend::new();
    with_audio_guest(1000, false, Some(mock.clone()), |cx, addr| {
        let pcm = open_path(cx, addr, b"/dev/snd/pcmC0D0p", oflags::O_RDWR).unwrap();
        configure_pcm(
            cx,
            addr,
            pcm,
            SNDRV_PCM_ACCESS_MMAP_INTERLEAVED,
            SampleFormat::S16Le,
            2,
            48_000,
            256,
            4,
        );
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();
        let ring_va = mem::mmap(
            cx,
            0,
            4096,
            appine_engine::prot::READ | appine_engine::prot::WRITE,
            crate::mm::flags::MAP_SHARED,
            pcm,
            0,
        )
        .unwrap();
        put(cx, ring_va, 0x1234_5678u32.to_le_bytes()).unwrap();

        // Fork the address space while mmapped, then HW_FREE + close fd: both parent and child
        // VMAs remain valid and coherent until unmapped.
        let child_mm = cx.mm_mut().fork().unwrap();
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_HW_FREE, 0).unwrap();
        fs::close(cx, pcm).unwrap();

        assert_eq!(u32::from_le_bytes(get(cx, ring_va).unwrap()), 0x1234_5678);
        let mut child_word = [0u8; 4];
        child_mm
            .borrow_mut()
            .read(UserSlice::new(ring_va, 4), &mut child_word)
            .unwrap();
        assert_eq!(u32::from_le_bytes(child_word), 0x1234_5678);

        // Release child and parent VMAs.
        child_mm.borrow_mut().release();
        mem::munmap(cx, ring_va, 4096).unwrap();
    });
    assert_eq!(mock.opened_count.load(Ordering::SeqCst), 1);
    assert_eq!(mock.closed_count.load(Ordering::SeqCst), 1);

    // SIGKILL mid-playback: terminating a process drops its fd table, closes the active
    // stream outside the BKL, and releases the substream slot cleanly.
    let mock_kill = MockAudioBackend::new();
    with_audio_guest(1000, false, Some(mock_kill.clone()), |cx, addr| {
        let pcm = open_path(cx, addr, b"/dev/snd/pcmC0D0p", oflags::O_RDWR).unwrap();
        configure_pcm(
            cx,
            addr,
            pcm,
            SNDRV_PCM_ACCESS_RW_INTERLEAVED,
            SampleFormat::S16Le,
            2,
            48_000,
            256,
            4,
        );
        configure_sw_params(cx, addr, pcm, 256, 256, 1024);
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();
        let zeros = vec![0u8; 256 * 4];
        cx.write_user(UserSlice::new(addr + 4096, zeros.len()), &zeros)
            .unwrap();
        assert_eq!(
            fs::write(cx, pcm, addr + 4096, zeros.len()).unwrap() as usize,
            zeros.len()
        );
        assert!(
            mock_kill
                .latest_stream()
                .unwrap()
                .started
                .load(Ordering::SeqCst)
        );
        assert_eq!(
            cx.kr()
                .audio
                .as_ref()
                .unwrap()
                .available_substreams(Direction::Playback),
            15
        );

        // Simulate process death clearing the fd table (as happens on SIGKILL).
        let group = cx.t.group.clone();
        crate::signal::group_exit(
            cx.kr(),
            &group,
            crate::process::ExitStatus::Signaled {
                signal: crate::process::Signal::KILL,
                pc: None,
                fault_addr: None,
                core_dumped: false,
            },
        );
        // Drop all open fds of the dying process, then release BKL (simulating thread exit).
        let closed = cx.fds_mut().close_range(0, usize::MAX, false);
        drop(closed);
        assert_eq!(
            cx.kr()
                .audio
                .as_ref()
                .unwrap()
                .available_substreams(Direction::Playback),
            16
        );
    });
    assert_eq!(mock_kill.opened_count.load(Ordering::SeqCst), 1);
    assert_eq!(mock_kill.closed_count.load(Ordering::SeqCst), 1);

    // Machine::start_with_devices + shutdown closes backend cleanly.
    let dir = temp_store_dir("machine");
    let mock2 = MockAudioBackend::new();
    let opts = crate::MachineOptions {
        rootfs: Some(dir.clone()),
        ..crate::MachineOptions::default()
    };
    let machine =
        crate::Machine::start_with_devices(&opts, None, Some(mock2.clone()), None).unwrap();
    machine.shutdown(crate::Power::PowerOff, Duration::from_secs(1));
    assert!(mock2.shutdown_count.load(Ordering::SeqCst) >= 1);
    drop(machine);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `SNDRV_PCM_IOCTL_STATUS`: (state, appl_ptr, hw_ptr, delay, avail).
fn pcm_status(cx: &mut Cx<'_>, addr: u64, fd: i32) -> (u32, u64, u64, i64, u64) {
    fs::ioctl(cx, fd, SNDRV_PCM_IOCTL_STATUS, addr).unwrap();
    let st: [u8; 152] = get(cx, addr).unwrap();
    (
        r_u32(&st, 0),
        r_u64(&st, 40),
        r_u64(&st, 48),
        r_i64(&st, 56),
        r_u64(&st, 64),
    )
}

/// `SNDRV_PCM_IOCTL_READI_FRAMES` of `frames` into guest memory at `data_addr`.
fn readi(cx: &mut Cx<'_>, addr: u64, fd: i32, data_addr: u64, frames: u64) -> Result<u64, Errno> {
    let mut xferi = [0u8; 24];
    w_u64(&mut xferi, 8, data_addr);
    w_u64(&mut xferi, 16, frames);
    put(cx, addr, xferi).unwrap();
    fs::ioctl(cx, fd, SNDRV_PCM_IOCTL_READI_FRAMES, addr)?;
    let out: [u8; 24] = get(cx, addr).unwrap();
    Ok(r_i64(&out, 0) as u64)
}

/// Decodes guest PCM bytes of `fmt` to `f32` samples.
fn decode_samples(fmt: SampleFormat, raw: &[u8]) -> Vec<f32> {
    raw.chunks_exact(fmt.bytes_per_sample())
        .map(|b| match fmt {
            SampleFormat::U8 => (b[0] as i32 - 128) as f32 / 128.0,
            SampleFormat::S16Le => i16::from_le_bytes([b[0], b[1]]) as f32 / 32768.0,
            SampleFormat::S24Le => {
                ((i32::from_le_bytes([b[0], b[1], b[2], b[3]]) << 8) >> 8) as f32 / 8388608.0
            }
            SampleFormat::S24_3Le => {
                ((i32::from_le_bytes([b[0], b[1], b[2], 0]) << 8) >> 8) as f32 / 8388608.0
            }
            SampleFormat::S32Le => {
                i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as f32 / 2147483648.0
            }
            SampleFormat::FloatLe => f32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        })
        .collect()
}

fn i16_samples(raw: &[u8]) -> Vec<i16> {
    raw.chunks_exact(2)
        .map(|b| i16::from_le_bytes([b[0], b[1]]))
        .collect()
}

/// Consecutive mono `i16` samples `start, start + 1, ...`, to find frames again in the ring.
fn ramp(start: i16, n: usize) -> Vec<i16> {
    (0..n).map(|i| start + i as i16).collect()
}

#[test]
fn capture_open_permission_slots_and_pcm_info_direction() {
    let mock = MockAudioBackend::new();
    with_audio_guest(1000, false, Some(mock.clone()), |cx, addr| {
        let card = cx.kr().audio.clone().unwrap();

        // Without the host's permission (Android's RECORD_AUDIO) the open fails cleanly with
        // EACCES and takes no slot; playback needs no permission.
        mock.capture_denied.store(Errno::EACCES.0, Ordering::SeqCst);
        assert_eq!(
            open_path(cx, addr, b"/dev/snd/pcmC0D0c", oflags::O_RDWR),
            Err(Errno::EACCES)
        );
        assert_eq!(card.available_substreams(Direction::Capture), 16);
        let play = open_path(cx, addr, b"/dev/snd/pcmC0D0p", oflags::O_RDWR).unwrap();
        mock.capture_denied.store(0, Ordering::SeqCst);

        // 16 capture substreams, independent of playback's 16.
        let mut caps = Vec::new();
        for _ in 0..MAX_CAPTURE_SUBSTREAMS {
            caps.push(open_path(cx, addr, b"/dev/snd/pcmC0D0c", oflags::O_RDWR).unwrap());
        }
        assert_eq!(
            open_path(cx, addr, b"/dev/snd/pcmC0D0c", oflags::O_RDWR),
            Err(Errno::EBUSY)
        );
        assert_eq!(
            open_path(
                cx,
                addr,
                b"/dev/snd/pcmC0D0c",
                oflags::O_RDWR | oflags::O_NONBLOCK
            ),
            Err(Errno::EAGAIN)
        );
        assert_eq!(card.available_substreams(Direction::Capture), 0);
        assert_eq!(card.available_substreams(Direction::Playback), 15);
        assert!(
            read_file_text(cx, addr, b"/proc/asound/card0/pcm0c/info")
                .unwrap()
                .contains("subdevices_avail: 0")
        );
        assert!(
            read_file_text(cx, addr, b"/proc/asound/card0/pcm0c/sub0/status")
                .unwrap()
                .starts_with("state: OPEN\n")
        );

        // PCM INFO on each fd reports its own direction and availability.
        fs::ioctl(cx, caps[3], SNDRV_PCM_IOCTL_INFO, addr).unwrap();
        let info: [u8; 288] = get(cx, addr).unwrap();
        assert_eq!(r_u32(&info, 4), 3);
        assert_eq!(r_u32(&info, 8), SNDRV_PCM_STREAM_CAPTURE);
        assert_eq!(r_u32(&info, 200), MAX_CAPTURE_SUBSTREAMS as u32);
        assert_eq!(r_u32(&info, 204), 0);
        fs::ioctl(cx, play, SNDRV_PCM_IOCTL_INFO, addr).unwrap();
        let info: [u8; 288] = get(cx, addr).unwrap();
        assert_eq!(r_u32(&info, 8), SNDRV_PCM_STREAM_PLAYBACK);
        assert_eq!(r_u32(&info, 204), 15);

        // Control PCM_INFO for the capture stream (what `arecord -l` enumerates).
        let ctl = open_path(cx, addr, b"/dev/snd/controlC0", oflags::O_RDWR).unwrap();
        let mut pi = [0u8; 288];
        w_u32(&mut pi, 4, 5);
        w_u32(&mut pi, 8, SNDRV_PCM_STREAM_CAPTURE);
        put(cx, addr, pi).unwrap();
        fs::ioctl(cx, ctl, SNDRV_CTL_IOCTL_PCM_INFO, addr).unwrap();
        let pi: [u8; 288] = get(cx, addr).unwrap();
        assert_eq!(r_u32(&pi, 4), 5);
        assert_eq!(r_u32(&pi, 8), SNDRV_PCM_STREAM_CAPTURE);
        assert_eq!(cstr_bytes(&pi[16..80]), b"Appine PCM");
        assert_eq!(r_u32(&pi, 204), 0);
        let mut pi = [0u8; 288];
        w_u32(&mut pi, 4, MAX_CAPTURE_SUBSTREAMS as u32);
        w_u32(&mut pi, 8, SNDRV_PCM_STREAM_CAPTURE);
        put(cx, addr, pi).unwrap();
        assert_eq!(
            fs::ioctl(cx, ctl, SNDRV_CTL_IOCTL_PCM_INFO, addr),
            Err(Errno::ENOENT)
        );

        // Wrong-direction transfers: a capture fd cannot be written, a playback fd cannot be read.
        assert_eq!(fs::write(cx, caps[0], addr + 4096, 64), Err(Errno::EINVAL));
        assert_eq!(fs::read(cx, play, addr + 4096, 64), Err(Errno::EINVAL));
        assert_eq!(readi(cx, addr, play, addr + 4096, 16), Err(Errno::EINVAL));

        for fd in caps {
            fs::close(cx, fd).unwrap();
        }
        fs::close(cx, play).unwrap();
        fs::close(cx, ctl).unwrap();
        assert_eq!(card.available_substreams(Direction::Capture), 16);
        assert_eq!(card.available_substreams(Direction::Playback), 16);
    });
    // No host stream was opened: AAudio input opens lazily on PREPARE.
    assert_eq!(mock.opened_count.load(Ordering::SeqCst), 0);
}

#[test]
fn capture_rw_reads_mock_frames_in_all_six_formats_and_advances_hw_ptr() {
    let mock = MockAudioBackend::new();
    with_audio_guest(1000, false, Some(mock.clone()), |cx, addr| {
        let frames = 256usize;
        let rate = 48_000u32;

        // Reference stereo sine wave in [-0.75, 0.75], as the host microphone delivers it.
        let mut input = Vec::with_capacity(frames * 2);
        for i in 0..frames {
            let phase = 2.0 * std::f32::consts::PI * 440.0 * (i as f32) / (rate as f32);
            input.push(0.75 * phase.sin());
            input.push(-0.5 * phase.cos());
        }
        let formats = [
            (SampleFormat::U8, 0.01f32),
            (SampleFormat::S16Le, 0.0001f32),
            (SampleFormat::S24Le, 0.0001f32),
            (SampleFormat::S24_3Le, 0.0001f32),
            (SampleFormat::S32Le, 0.0001f32),
            (SampleFormat::FloatLe, 0.0f32),
        ];

        for (fmt, tol) in formats {
            let pcm = open_path(cx, addr, b"/dev/snd/pcmC0D0c", oflags::O_RDWR).unwrap();
            configure_pcm(
                cx,
                addr,
                pcm,
                SNDRV_PCM_ACCESS_RW_INTERLEAVED,
                fmt,
                2,
                rate,
                256,
                4, // buffer = 1024 frames
            );
            configure_sw_params(cx, addr, pcm, 256, 1, 1024);
            fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();

            // PREPARE opened the host input stream lazily, without starting it.
            let stream = mock.latest_stream().unwrap();
            assert_eq!(stream.params.direction, Direction::Capture);
            assert_eq!(stream.params.format, fmt);
            assert_eq!(stream.params.rate, rate);
            assert!(!stream.started.load(Ordering::SeqCst));
            assert_eq!(pcm_status(cx, addr, pcm), (pcm_state::PREPARED, 0, 0, 0, 0));
            assert_eq!(poll_one(cx, addr, pcm, POLLIN | POLLRDNORM), 0);

            fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_START, 0).unwrap();
            assert!(stream.started.load(Ordering::SeqCst));
            assert_eq!(stream.produce_f32(&input, 32), RenderStatus::Continue);

            // hw_ptr advanced by the produced frames; avail and delay count unread frames.
            assert_eq!(
                pcm_status(cx, addr, pcm),
                (pcm_state::RUNNING, 0, 256, 256 + 32, 256)
            );
            assert_eq!(
                poll_one(cx, addr, pcm, POLLIN | POLLRDNORM | POLLOUT | POLLWRNORM),
                POLLIN | POLLRDNORM
            );

            let data_addr = addr + 4096;
            assert_eq!(readi(cx, addr, pcm, data_addr, frames as u64), Ok(256));
            let mut raw = vec![0u8; frames * 2 * fmt.bytes_per_sample()];
            cx.read_user(UserSlice::new(data_addr, raw.len()), &mut raw)
                .unwrap();
            for (i, (&got, &want)) in decode_samples(fmt, &raw).iter().zip(&input).enumerate() {
                assert!(
                    (got - want).abs() <= tol,
                    "format {fmt:?} sample {i}: got {got}, want {want}"
                );
            }
            let (state, appl, hw, _, avail) = pcm_status(cx, addr, pcm);
            assert_eq!((state, appl, hw, avail), (pcm_state::RUNNING, 256, 256, 0));
            assert_eq!(poll_one(cx, addr, pcm, POLLIN | POLLRDNORM), 0);
            fs::close(cx, pcm).unwrap();
        }

        // A non-blocking read of at least start_threshold frames starts a prepared stream
        // (Linux `__snd_pcm_lib_xfer`; arecord's start_threshold is 1) and finds nothing yet.
        let pcm = open_path(
            cx,
            addr,
            b"/dev/snd/pcmC0D0c",
            oflags::O_RDWR | oflags::O_NONBLOCK,
        )
        .unwrap();
        configure_pcm(
            cx,
            addr,
            pcm,
            SNDRV_PCM_ACCESS_RW_INTERLEAVED,
            SampleFormat::S16Le,
            1,
            rate,
            128,
            4,
        );
        configure_sw_params(cx, addr, pcm, 128, 1, 512);
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();
        assert_eq!(fs::read(cx, pcm, addr + 4096, 256), Err(Errno::EAGAIN));
        assert!(mock.latest_stream().unwrap().started.load(Ordering::SeqCst));
        assert_eq!(pcm_status(cx, addr, pcm).0, pcm_state::RUNNING);
        fs::close(cx, pcm).unwrap();

        // A blocking read(2) through the i16 host fallback waits for the producer to deliver
        // all requested frames, and auto-starts the stream itself.
        let pcm = open_path(cx, addr, b"/dev/snd/pcmC0D0c", oflags::O_RDWR).unwrap();
        configure_pcm(
            cx,
            addr,
            pcm,
            SNDRV_PCM_ACCESS_RW_INTERLEAVED,
            SampleFormat::S16Le,
            1,
            rate,
            128,
            4,
        );
        configure_sw_params(cx, addr, pcm, 128, 1, 512);
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();
        let producer = mock.latest_stream().unwrap();
        let feeder = std::thread::spawn(move || {
            let t0 = std::time::Instant::now();
            while !producer.started.load(Ordering::SeqCst) {
                assert!(t0.elapsed() < Duration::from_secs(10), "read never started");
                std::thread::sleep(Duration::from_millis(1));
            }
            std::thread::sleep(Duration::from_millis(15));
            assert_eq!(
                producer.produce_i16(&ramp(1, 100), 0),
                RenderStatus::Continue
            );
            std::thread::sleep(Duration::from_millis(15));
            assert_eq!(
                producer.produce_i16(&ramp(101, 100), 0),
                RenderStatus::Continue
            );
        });
        assert_eq!(fs::read(cx, pcm, addr + 4096, 400).unwrap(), 400);
        feeder.join().unwrap();
        let mut raw = vec![0u8; 400];
        cx.read_user(UserSlice::new(addr + 4096, 400), &mut raw)
            .unwrap();
        assert_eq!(i16_samples(&raw), ramp(1, 200));
        let (state, appl, hw, _, avail) = pcm_status(cx, addr, pcm);
        assert_eq!((state, appl, hw, avail), (pcm_state::RUNNING, 200, 200, 0));
        fs::close(cx, pcm).unwrap();
    });
    assert_eq!(mock.closed_count.load(Ordering::SeqCst), 8);
}

#[test]
fn capture_xrun_freewheel_rewind_forward_pause_drain_and_drop() {
    let mock = MockAudioBackend::new();
    with_audio_guest(1000, false, Some(mock.clone()), |cx, addr| {
        let pcm = open_path(cx, addr, b"/dev/snd/pcmC0D0c", oflags::O_RDWR).unwrap();
        configure_pcm(
            cx,
            addr,
            pcm,
            SNDRV_PCM_ACCESS_RW_INTERLEAVED,
            SampleFormat::S16Le,
            1,
            48_000,
            128,
            4, // buffer = 512 frames
        );
        let boundary = configure_sw_params(cx, addr, pcm, 64, 1, 512);
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_START, 0).unwrap();
        let stream = mock.latest_stream().unwrap();
        let ring_samples = || {
            let mut raw = vec![0u8; 512 * 2];
            stream.ring.read_frames(0, &mut raw);
            i16_samples(&raw)
        };

        // Overrun: 400 frames fit; of the next 200 only 112 do. The producer keeps the 400 unread
        // frames, fills the buffer, and enters XRUN (stop_threshold == buffer_size).
        assert_eq!(stream.produce_i16(&ramp(1, 400), 0), RenderStatus::Continue);
        assert_eq!(stream.produce_i16(&ramp(1001, 200), 0), RenderStatus::Stop);
        let (state, appl, hw, _, avail) = pcm_status(cx, addr, pcm);
        assert_eq!((state, appl, hw, avail), (pcm_state::XRUN, 0, 512, 512));
        let ring = ring_samples();
        assert_eq!(ring[..400], ramp(1, 400)[..]);
        assert_eq!(ring[400..], ramp(1001, 112)[..]);
        assert_eq!(
            poll_one(cx, addr, pcm, POLLIN | POLLRDNORM),
            POLLIN | POLLRDNORM | POLLERR
        );
        assert_eq!(readi(cx, addr, pcm, addr + 4096, 64), Err(Errno::EPIPE));
        assert_eq!(fs::read(cx, pcm, addr + 4096, 128), Err(Errno::EPIPE));
        // An overrun stream takes no more input.
        assert_eq!(stream.produce_i16(&ramp(1, 10), 0), RenderStatus::Stop);
        assert_eq!(pcm_status(cx, addr, pcm).2, 512);

        // PREPARE recovers with fresh pointers.
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();
        assert_eq!(pcm_status(cx, addr, pcm), (pcm_state::PREPARED, 0, 0, 0, 0));

        // Freewheeling (stop_threshold == boundary, PulseAudio/PipeWire): hw_ptr runs past the
        // reader, the oldest frames are overwritten, and the stream keeps RUNNING.
        configure_sw_params(cx, addr, pcm, 64, 1, boundary);
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_START, 0).unwrap();
        assert_eq!(stream.produce_i16(&ramp(1, 600), 0), RenderStatus::Continue);
        let (state, appl, hw, _, avail) = pcm_status(cx, addr, pcm);
        assert_eq!((state, appl, hw, avail), (pcm_state::RUNNING, 0, 600, 600));
        let ring = ring_samples();
        assert_eq!(ring[87], 600); // frame 599 at 599 % 512
        assert_eq!(ring[88], 89); // frame 88, the oldest one kept

        // FORWARD skips unread frames; REWIND returns over frames already read, up to the buffer.
        put(cx, addr, 1000u64.to_le_bytes()).unwrap();
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_FORWARD, addr).unwrap();
        assert_eq!(u64::from_le_bytes(get(cx, addr).unwrap()), 600);
        put(cx, addr, 1000u64.to_le_bytes()).unwrap();
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_REWIND, addr).unwrap();
        assert_eq!(u64::from_le_bytes(get(cx, addr).unwrap()), 512);
        put(cx, addr, 412u64.to_le_bytes()).unwrap();
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_FORWARD, addr).unwrap();
        assert_eq!(u64::from_le_bytes(get(cx, addr).unwrap()), 412);
        let (_, appl, hw, _, avail) = pcm_status(cx, addr, pcm);
        assert_eq!((appl, hw, avail), (500, 600, 100));

        // PAUSE/RESUME backend errors must roll back the ring state instead of leaving it stuck.
        stream.pause_err.store(Errno::EIO.0, Ordering::SeqCst);
        assert_eq!(
            fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PAUSE, 1),
            Err(Errno::EIO)
        );
        assert_eq!(pcm_status(cx, addr, pcm).0, pcm_state::RUNNING);
        stream.pause_err.store(0, Ordering::SeqCst);

        // PAUSE: the producer is refused, frames captured before stay readable (Linux).
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PAUSE, 1).unwrap();
        assert!(stream.paused.load(Ordering::SeqCst));
        assert_eq!(stream.produce_i16(&ramp(1, 10), 0), RenderStatus::Stop);
        assert_eq!(
            poll_one(cx, addr, pcm, POLLIN | POLLRDNORM),
            POLLIN | POLLRDNORM
        );
        assert_eq!(readi(cx, addr, pcm, addr + 4096, 50), Ok(50));

        // Unpause / RESUME error keeps the stream PAUSED.
        stream.pause_err.store(Errno::EIO.0, Ordering::SeqCst);
        assert_eq!(
            fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PAUSE, 0),
            Err(Errno::EIO)
        );
        assert_eq!(pcm_status(cx, addr, pcm).0, pcm_state::PAUSED);
        assert_eq!(
            fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_RESUME, 0),
            Err(Errno::EIO)
        );
        assert_eq!(pcm_status(cx, addr, pcm).0, pcm_state::PAUSED);
        stream.pause_err.store(0, Ordering::SeqCst);

        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PAUSE, 0).unwrap();
        assert!(!stream.paused.load(Ordering::SeqCst));
        assert_eq!(pcm_status(cx, addr, pcm).0, pcm_state::RUNNING);

        // DRAIN stops the host stream at once; the 50 unread frames stay readable (DRAINING),
        // then a read that empties the ring ends in SETUP.
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_DRAIN, 0).unwrap();
        assert!(stream.stopped.load(Ordering::SeqCst));
        assert_eq!(pcm_status(cx, addr, pcm).0, pcm_state::DRAINING);
        assert_eq!(
            poll_one(cx, addr, pcm, POLLIN | POLLRDNORM),
            POLLIN | POLLRDNORM
        );
        assert_eq!(
            fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_DELAY, addr),
            Err(Errno::EBADFD)
        );
        assert_eq!(stream.produce_i16(&ramp(1, 10), 0), RenderStatus::Stop);
        assert_eq!(readi(cx, addr, pcm, addr + 4096, 128), Ok(50));
        assert_eq!(pcm_status(cx, addr, pcm).0, pcm_state::SETUP);
        assert_eq!(readi(cx, addr, pcm, addr + 4096, 128), Err(Errno::EBADFD));
        assert_eq!(
            poll_one(cx, addr, pcm, POLLIN | POLLRDNORM),
            POLLIN | POLLRDNORM | POLLERR
        );

        // DROP stops a running stream and leaves nothing to read.
        configure_sw_params(cx, addr, pcm, 64, 1, 512);
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_START, 0).unwrap();
        assert!(stream.started.load(Ordering::SeqCst));
        assert_eq!(stream.produce_i16(&ramp(1, 64), 0), RenderStatus::Continue);
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_DROP, 0).unwrap();
        assert!(stream.stopped.load(Ordering::SeqCst));
        assert_eq!(pcm_status(cx, addr, pcm).0, pcm_state::SETUP);
        assert_eq!(readi(cx, addr, pcm, addr + 4096, 64), Err(Errno::EBADFD));

        // DRAIN with nothing unread goes straight to SETUP; a prepared stream stays PREPARED.
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_START, 0).unwrap();
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_DRAIN, 0).unwrap();
        assert_eq!(pcm_status(cx, addr, pcm).0, pcm_state::SETUP);
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_DRAIN, 0).unwrap();
        assert_eq!(pcm_status(cx, addr, pcm).0, pcm_state::PREPARED);

        fs::close(cx, pcm).unwrap();
    });
    // One host stream across every PREPARE, closed with the fd.
    assert_eq!(mock.opened_count.load(Ordering::SeqCst), 1);
    assert_eq!(mock.closed_count.load(Ordering::SeqCst), 1);
}

#[test]
fn capture_mmap_sync_ptr_and_pollin_epoll() {
    let mock = MockAudioBackend::new();
    with_audio_guest(1000, false, Some(mock.clone()), |cx, addr| {
        let pcm = open_path(cx, addr, b"/dev/snd/pcmC0D0c", oflags::O_RDWR).unwrap();
        configure_pcm(
            cx,
            addr,
            pcm,
            SNDRV_PCM_ACCESS_MMAP_INTERLEAVED,
            SampleFormat::S16Le,
            2,
            48_000,
            256,
            4, // buffer = 1024 frames = 4096 bytes
        );
        configure_sw_params(cx, addr, pcm, 256, 1, 1024);
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_PREPARE, 0).unwrap();

        // Status/control mmap returns ENXIO (SYNC_PTR instead); the data ring maps at offset 0.
        assert_eq!(
            mem::mmap(
                cx,
                0,
                4096,
                appine_engine::prot::READ,
                crate::mm::flags::MAP_SHARED,
                pcm,
                SNDRV_PCM_MMAP_OFFSET_STATUS,
            ),
            Err(Errno::ENXIO)
        );
        let ring_va = mem::mmap(
            cx,
            0,
            4096,
            appine_engine::prot::READ | appine_engine::prot::WRITE,
            crate::mm::flags::MAP_SHARED,
            pcm,
            SNDRV_PCM_MMAP_OFFSET_DATA,
        )
        .unwrap();

        // Moving appl_ptr through SYNC_PTR never starts capture (alsa-lib issues START).
        let mut sp = [0u8; 136];
        w_u32(&mut sp, 0, SNDRV_PCM_SYNC_PTR_AVAIL_MIN);
        w_u64(&mut sp, 72, 0);
        put(cx, addr, sp).unwrap();
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_SYNC_PTR, addr).unwrap();
        let sp: [u8; 136] = get(cx, addr).unwrap();
        assert_eq!(r_u32(&sp, 8), pcm_state::PREPARED);
        assert!(!mock.latest_stream().unwrap().started.load(Ordering::SeqCst));

        // Level-triggered epoll on EPOLLIN stays quiet until frames arrive.
        let ep = poll::epoll_create1(cx, 0).unwrap() as i32;
        let mut ev = [0u8; 16];
        w_u32(&mut ev, 0, POLLIN as u32);
        w_u64(&mut ev, 8, 0xcafe);
        put(cx, addr, ev).unwrap();
        poll::epoll_ctl(cx, ep, 1, pcm, addr).unwrap();
        let now = || Some(std::time::Instant::now());
        assert_eq!(
            poll::epoll_pwait(cx, ep, addr + 256, 4, now(), 0, 0).unwrap(),
            0
        );

        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_START, 0).unwrap();
        let stream = mock.latest_stream().unwrap();
        let input: Vec<f32> = (0..300).flat_map(|_| [0.5f32, -0.5]).collect();
        assert_eq!(stream.produce_f32(&input, 0), RenderStatus::Continue);
        assert_eq!(
            poll::epoll_pwait(cx, ep, addr + 256, 4, now(), 0, 0).unwrap(),
            1
        );
        let out_ev: [u8; 16] = get(cx, addr + 256).unwrap();
        assert_eq!(r_u32(&out_ev, 0), POLLIN as u32);
        assert_eq!(r_u64(&out_ev, 8), 0xcafe);

        // SYNC_PTR reads hw_ptr; the guest reads the frames straight from its mapping.
        let mut sp = [0u8; 136];
        w_u32(
            &mut sp,
            0,
            SNDRV_PCM_SYNC_PTR_HWSYNC | SNDRV_PCM_SYNC_PTR_APPL | SNDRV_PCM_SYNC_PTR_AVAIL_MIN,
        );
        put(cx, addr, sp).unwrap();
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_SYNC_PTR, addr).unwrap();
        let sp: [u8; 136] = get(cx, addr).unwrap();
        assert_eq!(r_u32(&sp, 8), pcm_state::RUNNING);
        assert_eq!(r_u64(&sp, 16), 300);
        assert_eq!(r_u64(&sp, 72), 0);
        let mut raw = vec![0u8; 300 * 4];
        cx.read_user(UserSlice::new(ring_va, raw.len()), &mut raw)
            .unwrap();
        let samples = i16_samples(&raw);
        assert!(samples.chunks_exact(2).all(|f| f == [16384, -16384]));

        // Committing appl_ptr consumes them: no more POLLIN.
        let mut sp = [0u8; 136];
        w_u32(&mut sp, 0, SNDRV_PCM_SYNC_PTR_AVAIL_MIN);
        w_u64(&mut sp, 72, 300);
        put(cx, addr, sp).unwrap();
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_SYNC_PTR, addr).unwrap();
        let (_, appl, hw, _, avail) = pcm_status(cx, addr, pcm);
        assert_eq!((appl, hw, avail), (300, 300, 0));
        assert_eq!(poll_one(cx, addr, pcm, POLLIN | POLLRDNORM), 0);
        assert_eq!(
            poll::epoll_pwait(cx, ep, addr + 256, 4, now(), 0, 0).unwrap(),
            0
        );

        // Edge-triggered epoll (`EPOLLIN | EPOLLET`) and nested epoll on capture must count
        // arrivals in the read direction (`arrivals()[0]`), so new captured frames re-arm the edge
        // even while the ring stays above `avail_min` (e.g. partial SYNC_PTR consumption).
        const EPOLLET: u32 = 1 << 31;
        let ep_et = poll::epoll_create1(cx, 0).unwrap() as i32;
        let mut ev = [0u8; 16];
        w_u32(&mut ev, 0, (POLLIN as u32) | EPOLLET);
        w_u64(&mut ev, 8, 0xbeef);
        put(cx, addr, ev).unwrap();
        poll::epoll_ctl(cx, ep_et, 1, pcm, addr).unwrap();

        let ep_outer = poll::epoll_create1(cx, 0).unwrap() as i32;
        w_u32(&mut ev, 0, (POLLIN as u32) | EPOLLET);
        w_u64(&mut ev, 8, 0xfeed);
        put(cx, addr, ev).unwrap();
        poll::epoll_ctl(cx, ep_outer, 1, ep, addr).unwrap();

        // First burst brings avail to 300 (>= avail_min 256): both ET and nested ET fire once.
        assert_eq!(stream.produce_f32(&input, 0), RenderStatus::Continue);
        assert_eq!(
            poll::epoll_pwait(cx, ep_et, addr + 256, 4, now(), 0, 0).unwrap(),
            1
        );
        assert_eq!(
            poll::epoll_pwait(cx, ep_outer, addr + 256, 4, now(), 0, 0).unwrap(),
            1
        );
        // Consume only 10 frames via SYNC_PTR (avail = 290 >= 256, no read(2) drain): quiet.
        let mut sp = [0u8; 136];
        w_u32(&mut sp, 0, SNDRV_PCM_SYNC_PTR_AVAIL_MIN);
        w_u64(&mut sp, 72, 310);
        put(cx, addr, sp).unwrap();
        fs::ioctl(cx, pcm, SNDRV_PCM_IOCTL_SYNC_PTR, addr).unwrap();
        assert_eq!(
            poll::epoll_pwait(cx, ep_et, addr + 256, 4, now(), 0, 0).unwrap(),
            0
        );
        assert_eq!(
            poll::epoll_pwait(cx, ep_outer, addr + 256, 4, now(), 0, 0).unwrap(),
            0
        );

        // Second burst while still readable must re-trigger both ET and nested ET.
        let more: Vec<f32> = (0..100).flat_map(|_| [0.25f32, -0.25]).collect();
        assert_eq!(stream.produce_f32(&more, 0), RenderStatus::Continue);
        assert_eq!(
            poll::epoll_pwait(cx, ep_et, addr + 256, 4, now(), 0, 0).unwrap(),
            1
        );
        let out_ev: [u8; 16] = get(cx, addr + 256).unwrap();
        assert_eq!(r_u32(&out_ev, 0), POLLIN as u32);
        assert_eq!(r_u64(&out_ev, 8), 0xbeef);
        assert_eq!(
            poll::epoll_pwait(cx, ep_outer, addr + 256, 4, now(), 0, 0).unwrap(),
            1
        );
        let out_ev: [u8; 16] = get(cx, addr + 256).unwrap();
        assert_eq!(r_u32(&out_ev, 0), POLLIN as u32);
        assert_eq!(r_u64(&out_ev, 8), 0xfeed);

        fs::close(cx, ep_outer).unwrap();
        fs::close(cx, ep_et).unwrap();
        fs::close(cx, ep).unwrap();
        mem::munmap(cx, ring_va, 4096).unwrap();
        fs::close(cx, pcm).unwrap();
    });
}

#[test]
fn timer_system_clock_start_stop_poll_and_read_ticks() {
    let mock = MockAudioBackend::new();
    with_audio_guest(1000, false, Some(mock), |cx, addr| {
        let tfd = open_path(cx, addr, b"/dev/snd/timer", oflags::O_RDONLY).unwrap();

        fs::ioctl(cx, tfd, SNDRV_TIMER_IOCTL_PVERSION, addr).unwrap();
        assert_eq!(
            u32::from_le_bytes(get(cx, addr).unwrap()),
            SNDRV_TIMER_VERSION
        );

        // NEXT_DEVICE: NONE -> GLOBAL/SYSTEM -> NONE
        let mut tid = [0u8; 20];
        w_i32(&mut tid, 0, SNDRV_TIMER_CLASS_NONE);
        put(cx, addr, tid).unwrap();
        fs::ioctl(cx, tfd, SNDRV_TIMER_IOCTL_NEXT_DEVICE, addr).unwrap();
        let tid: [u8; 20] = get(cx, addr).unwrap();
        assert_eq!(r_i32(&tid, 0), SNDRV_TIMER_CLASS_GLOBAL);
        assert_eq!(r_i32(&tid, 12), SNDRV_TIMER_GLOBAL_SYSTEM);

        // GINFO & GSTATUS
        let mut ginfo = [0u8; 248];
        ginfo[..20].copy_from_slice(&tid);
        put(cx, addr, ginfo).unwrap();
        fs::ioctl(cx, tfd, SNDRV_TIMER_IOCTL_GINFO, addr).unwrap();
        let ginfo: [u8; 248] = get(cx, addr).unwrap();
        assert_eq!(r_u64(&ginfo, 184), SYSTEM_TIMER_RESOLUTION_NS);
        assert_eq!(cstr_bytes(&ginfo[92..172]), b"system timer");

        // SELECT + INFO + PARAMS (5 ms interval) + START
        let mut sel = [0u8; 52];
        sel[..20].copy_from_slice(&tid);
        put(cx, addr, sel).unwrap();
        fs::ioctl(cx, tfd, SNDRV_TIMER_IOCTL_SELECT, addr).unwrap();

        fs::ioctl(cx, tfd, SNDRV_TIMER_IOCTL_INFO, addr).unwrap();
        let info: [u8; 232] = get(cx, addr).unwrap();
        assert_eq!(r_u64(&info, 160), SYSTEM_TIMER_RESOLUTION_NS);

        let mut params = [0u8; 80];
        w_u32(&mut params, 4, 5); // 5 ticks = 5 ms
        put(cx, addr, params).unwrap();
        fs::ioctl(cx, tfd, SNDRV_TIMER_IOCTL_PARAMS, addr).unwrap();
        fs::ioctl(cx, tfd, SNDRV_TIMER_IOCTL_START, 0).unwrap();

        // Wait via ppoll (timeout 500 ms) for timer expiration.
        let mut pfd = [0u8; 8];
        w_i32(&mut pfd, 0, tfd);
        pfd[4..6].copy_from_slice(&(POLLIN | POLLRDNORM).to_le_bytes());
        put(cx, addr, pfd).unwrap();
        let mut ts = [0u8; 16];
        w_i64(&mut ts, 8, 500_000_000);
        put(cx, addr + 16, ts).unwrap();
        assert_eq!(poll::ppoll(cx, addr, 1, addr + 16, 0, 0).unwrap(), 1);
        let out_pfd: [u8; 8] = get(cx, addr).unwrap();
        assert_eq!(
            i16::from_le_bytes([out_pfd[6], out_pfd[7]]),
            POLLIN | POLLRDNORM
        );

        // Read 8-byte snd_timer_read record.
        assert_eq!(fs::read(cx, tfd, addr + 256, 8).unwrap(), 8);
        let rec: [u8; 8] = get(cx, addr + 256).unwrap();
        assert_eq!(r_u32(&rec, 0), SYSTEM_TIMER_RESOLUTION_NS as u32);
        assert!(r_u32(&rec, 4) >= 5);

        // STOP disarms timer.
        fs::ioctl(cx, tfd, SNDRV_TIMER_IOCTL_STOP, 0).unwrap();
        fs::close(cx, tfd).unwrap();

        // Verify TREAD64 32-byte snd_timer_tread mode.
        let tfd2 = open_path(cx, addr, b"/dev/snd/timer", oflags::O_RDONLY).unwrap();
        put(cx, addr, 1i32.to_le_bytes()).unwrap();
        fs::ioctl(cx, tfd2, SNDRV_TIMER_IOCTL_TREAD64, addr).unwrap();
        put(cx, addr, sel).unwrap();
        fs::ioctl(cx, tfd2, SNDRV_TIMER_IOCTL_SELECT, addr).unwrap();
        put(cx, addr, params).unwrap();
        fs::ioctl(cx, tfd2, SNDRV_TIMER_IOCTL_PARAMS, addr).unwrap();
        fs::ioctl(cx, tfd2, SNDRV_TIMER_IOCTL_START, 0).unwrap();
        assert_eq!(fs::read(cx, tfd2, addr + 256, 32).unwrap(), 32);
        let tread: [u8; 32] = get(cx, addr + 256).unwrap();
        assert_eq!(r_u32(&tread, 0), SNDRV_TIMER_EVENT_TICK);
        assert!(r_u32(&tread, 24) >= 5);
        fs::close(cx, tfd2).unwrap();
    });
}
