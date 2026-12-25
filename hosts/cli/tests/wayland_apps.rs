//! Headless end-to-end tests running real Alpine Wayland clients (`weston-simple-shm`,
//! `wl-clipboard`, `foot`) and rootful `Xwayland` (`appine-x11` + `xsetroot` + `xrandr`) against
//! `appine-kernel` + `appine-wayland` (`Compositor`).
//!
//! Opt-in via `APPINE_REQUIRE_WAYLAND_APPS=1` so offline `cargo test --workspace` skips cleanly.
//! Uses a cached, stamped Alpine store under `target/wayland-apps/store` (or
//! `APPINE_WAYLAND_APPS_STORE`).
#![cfg(all(target_os = "linux", target_arch = "aarch64"))]

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use appine_kernel::display::DisplayBackend;
use appine_kernel::{ExitStatus, Machine, MachineOptions, Stdio, Tier};
use appine_wayland::keymap::{KEY_ENTER, MOD_SHIFT, ascii_char_to_evdev};
use appine_wayland::{
    Compositor, DisplaySink, OutputConfig, Rect, RenderedFrame, SceneSnapshot, WindowSummary,
};

const PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const STORE_SCHEMA_VERSION: &str = "v1";
const ALPINE_PACKAGES: &str = "weston-clients wl-clipboard foot font-dejavu xwayland mesa-egl xkbcomp xkeyboard-config xsetroot xrandr";
const APPINE_X11_SH: &[u8] = include_bytes!("../../../android/app/src/main/assets/appine-x11.sh");

/// Serializes access to the cached SQLite inode store across tests in this binary so
/// `cargo test -p appine-run --test wayland_apps` works without `--test-threads=1`.
static STORE_LOCK: Mutex<()> = Mutex::new(());

fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn wait_condvar<T>(
    lock: &Mutex<T>,
    cvar: &Condvar,
    timeout: Duration,
    mut pred: impl FnMut(&T) -> bool,
) -> bool {
    let deadline = Instant::now() + timeout;
    let mut guard = lock_unpoisoned(lock);
    while !pred(&guard) {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return false;
        }
        guard = cvar
            .wait_timeout(guard, rem)
            .unwrap_or_else(|e| e.into_inner())
            .0;
    }
    true
}

fn acquire_store(test_name: &str) -> Option<(MutexGuard<'static, ()>, &'static Path)> {
    if std::env::var_os("APPINE_REQUIRE_WAYLAND_APPS").is_none_or(|v| v != "1") {
        eprintln!("skipping {test_name}: set APPINE_REQUIRE_WAYLAND_APPS=1");
        return None;
    }
    Some((lock_unpoisoned(&STORE_LOCK), ensure_wayland_apps_store()))
}

// ---- Mock DisplaySink ----

#[derive(Default)]
struct SinkState {
    windows: Vec<WindowSummary>,
    ime_active: bool,
    guest_clipboards: Vec<String>,
}

struct TestSink {
    inner: Mutex<SinkState>,
    cvar: Condvar,
}

impl TestSink {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(SinkState::default()),
            cvar: Condvar::new(),
        })
    }

    fn wait_for(&self, timeout: Duration, pred: impl FnMut(&SinkState) -> bool) -> bool {
        wait_condvar(&self.inner, &self.cvar, timeout, pred)
    }
}

impl DisplaySink for TestSink {
    fn request_frame(&self) {
        let _s = lock_unpoisoned(&self.inner);
        self.cvar.notify_all();
    }

    fn on_windows_changed(&self, windows: Vec<WindowSummary>, _active_id: Option<u64>) {
        lock_unpoisoned(&self.inner).windows = windows;
        self.cvar.notify_all();
    }

    fn on_ime_state(&self, active: bool, _cursor_rect: Option<Rect>) {
        lock_unpoisoned(&self.inner).ime_active = active;
        self.cvar.notify_all();
    }

    fn on_guest_clipboard(&self, text: String) {
        lock_unpoisoned(&self.inner).guest_clipboards.push(text);
        self.cvar.notify_all();
    }
}

// ---- Background console capture (prevents PTY buffer stalls & unwind deadlocks) ----

struct ConsoleCapture {
    machine: Arc<Machine>,
    console: u32,
    buf: Arc<(Mutex<String>, Condvar)>,
    thread: Option<JoinHandle<()>>,
}

impl ConsoleCapture {
    fn spawn(machine: &Arc<Machine>, console: u32) -> Self {
        let buf = Arc::new((Mutex::new(String::new()), Condvar::new()));
        let reader_buf = Arc::clone(&buf);
        let reader_machine = Arc::clone(machine);
        let thread = std::thread::Builder::new()
            .name(format!("wayland-console-{console}"))
            .spawn(move || {
                let mut raw = [0u8; 4096];
                while let Ok(n @ 1..) = reader_machine.read_console(console, &mut raw) {
                    let (lock, cvar) = &*reader_buf;
                    lock_unpoisoned(lock).push_str(&String::from_utf8_lossy(&raw[..n]));
                    cvar.notify_all();
                }
            })
            .expect("spawn console capture thread");
        Self {
            machine: Arc::clone(machine),
            console,
            buf,
            thread: Some(thread),
        }
    }

    fn wait_for_contains(&self, needle: &str, timeout: Duration) -> bool {
        wait_condvar(&self.buf.0, &self.buf.1, timeout, |s| s.contains(needle))
    }

    fn snapshot(&self) -> String {
        lock_unpoisoned(&self.buf.0).clone()
    }

    fn finish(mut self) -> String {
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        self.snapshot()
    }
}

impl Drop for ConsoleCapture {
    fn drop(&mut self) {
        if let Some(handle) = self.thread.take() {
            // Unblock the reader thread immediately on panic/early-return unwinds so joining it
            // cannot deadlock while a guest client is still running.
            let _ = self.machine.close_console(self.console);
            let _ = handle.join();
        }
    }
}

struct GuestProc {
    machine: Arc<Machine>,
    pid: u32,
    console: u32,
    capture: ConsoleCapture,
}

impl GuestProc {
    fn spawn(machine: &Arc<Machine>, path: &[u8], argv: &[Vec<u8>], env: &[Vec<u8>]) -> Self {
        let console = machine.open_console(24, 120).unwrap();
        let capture = ConsoleCapture::spawn(machine, console);
        let pid = machine
            .spawn(path, argv, env, Stdio::Console(console))
            .expect("spawn guest process");
        Self {
            machine: Arc::clone(machine),
            pid,
            console,
            capture,
        }
    }

    fn write(&self, bytes: &[u8]) {
        self.machine.write_console(self.console, bytes).unwrap();
    }

    fn wait_output(&self, needle: &str, timeout: Duration) -> bool {
        self.capture.wait_for_contains(needle, timeout)
    }

    fn output(&self) -> String {
        self.capture.snapshot()
    }

    fn wait(self) -> (ExitStatus, String) {
        let status = self.machine.wait(self.pid);
        let out = self.capture.finish();
        let _ = self.machine.close_console(self.console);
        (status, out)
    }

    fn wait_ok(self, label: &str) -> String {
        let (status, out) = self.wait();
        assert_eq!(status, ExitStatus::Exited(0), "{label} failed:\n{out}");
        out
    }
}

// ---- Cached Alpine rootfs store preparation ----

fn fnv1a_64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ b as u64).wrapping_mul(0x0100_0000_01b3)
    })
}

fn find_alpine_tarball() -> Option<PathBuf> {
    if let Ok(p) = std::env::var("APPINE_ROOTFS_TARBALL") {
        let path = PathBuf::from(p);
        if path.is_file() {
            return Some(path);
        }
    }
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/rootfs");
    let mut found: Vec<PathBuf> = std::fs::read_dir(&dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let name = p.file_name().unwrap_or_default().to_string_lossy();
            name.starts_with("alpine-minirootfs-") && name.ends_with("-aarch64.tar.gz")
        })
        .collect();
    found.sort_by_key(|p| {
        p.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .split(|c: char| !c.is_ascii_digit())
            .filter_map(|n| n.parse::<u64>().ok())
            .collect::<Vec<_>>()
    });
    found.pop()
}

fn machine_options(store: &Path, tier: Tier) -> MachineOptions {
    MachineOptions {
        tier,
        native_guest: None,
        rootfs: Some(store.to_path_buf()),
        memory_limit: None,
        low_port_offset: None,
        always_map_low_ports: false,
        exception_trace: false,
    }
}

fn assert_machine_clean(machine: &Machine, label: &str, out: &str) {
    let kills = machine.take_kills();
    let stall = machine.stall();
    assert!(
        kills.is_empty(),
        "{label}: unexpected kernel kills: {kills:?}\noutput:\n{out}"
    );
    assert!(
        stall.is_none(),
        "{label}: unexpected BKL stall: {stall:?}\noutput:\n{out}"
    );
    assert!(
        !out.contains("appine: internal error"),
        "{label}: kernel internal error in output:\n{out}"
    );
}

fn run_root_script(machine: &Arc<Machine>, script: &str) -> (ExitStatus, String) {
    let mut env = vec![PATH.as_bytes().to_vec(), b"HOME=/root".to_vec()];
    for var in [
        "http_proxy",
        "https_proxy",
        "no_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
    ] {
        if let Ok(v) = std::env::var(var)
            && !v.is_empty()
        {
            env.push(format!("{var}={v}").into_bytes());
        }
    }
    let argv = [b"sh".to_vec(), b"-c".to_vec(), script.as_bytes().to_vec()];
    GuestProc::spawn(machine, b"/bin/sh", &argv, &env).wait()
}

fn ensure_wayland_apps_store() -> &'static PathBuf {
    static STORE: OnceLock<PathBuf> = OnceLock::new();
    STORE.get_or_init(|| {
        let tarball = find_alpine_tarball().expect(
            "Alpine minirootfs tarball not found in target/rootfs/; run scripts/fetch-rootfs",
        );
        let tarball_name = tarball.file_name().unwrap().to_string_lossy();
        let expected_stamp = format!(
            "schema={STORE_SCHEMA_VERSION}\ntarball={tarball_name}\npackages={ALPINE_PACKAGES}\nappine_x11_fnv1a={:016x}\n",
            fnv1a_64(APPINE_X11_SH)
        );
        let store = match std::env::var("APPINE_WAYLAND_APPS_STORE") {
            Ok(p) if !p.is_empty() => PathBuf::from(p),
            _ => Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/wayland-apps/store"),
        };
        let stamp_path = store.with_extension("stamp");

        if store.join("meta.db").is_file()
            && std::fs::read_to_string(&stamp_path).ok().as_deref() == Some(expected_stamp.as_str())
        {
            return store;
        }

        let t0 = Instant::now();
        if let Some(parent) = store.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let _ = std::fs::remove_file(&stamp_path);
        let _ = std::fs::remove_dir_all(&store);

        appine_kernel::import_rootfs(&store, &tarball).expect("import Alpine minirootfs");
        appine_kernel::write_file(
            &store,
            "/usr/local/bin/appine-x11",
            APPINE_X11_SH,
            0o755,
            true,
            0,
            0,
        )
        .expect("install /usr/local/bin/appine-x11");

        let machine = Arc::new(
            Machine::start_with_devices(&machine_options(&store, Tier::Dbt), None, None, None)
                .unwrap(),
        );
        let install_script = format!(
            r#"
set -eu
id guiuser >/dev/null 2>&1 || adduser -D -u 1000 guiuser
ok=0
for attempt in 1 2 3; do
    if apk update && apk add --no-cache {ALPINE_PACKAGES}; then
        ok=1; break
    fi
    echo "apk attempt $attempt failed, retrying..." >&2
    sleep 2
done
[ "$ok" -eq 1 ]
for cmd in weston-simple-shm wl-copy wl-paste foot Xwayland xsetroot xrandr xkbcomp; do
    command -v "$cmd" >/dev/null 2>&1 || {{ echo "missing command: $cmd" >&2; exit 1; }}
done
echo "WAYLAND_APPS_READY"
"#
        );
        let (status, out) = run_root_script(&machine, &install_script);
        assert_machine_clean(&machine, "apk setup", &out);
        drop(machine);
        assert_eq!(
            status,
            ExitStatus::Exited(0),
            "installing Alpine Wayland packages failed:\n{out}"
        );
        assert!(
            out.contains("WAYLAND_APPS_READY"),
            "missing ready marker:\n{out}"
        );

        appine_kernel::sync_store(&store).expect("sync wayland-apps store");
        std::fs::write(&stamp_path, &expected_stamp).expect("write store stamp");
        eprintln!(
            "prepared cached wayland-apps store at {} in {:.2}s",
            store.display(),
            t0.elapsed().as_secs_f64()
        );
        store
    })
}

// ---- Session & pixel helpers ----

struct WaylandSession {
    machine: Arc<Machine>,
    comp: Arc<Compositor>,
    sink: Arc<TestSink>,
}

impl WaylandSession {
    fn start(store: &Path, tier: Tier, output: OutputConfig) -> Self {
        let sink = TestSink::new();
        let comp = Compositor::new(output, Arc::clone(&sink) as Arc<dyn DisplaySink>);
        let display: Arc<dyn DisplayBackend> = comp.clone();
        let machine = Arc::new(
            Machine::start_with_devices(&machine_options(store, tier), None, None, Some(display))
                .expect("start Machine with Wayland compositor"),
        );

        let prep = r#"
set -eu
test -S /run/appine/wayland-0
mkdir -p /run/user && mkdir -m 0700 -p /run/user/1000 && chown 1000:1000 /run/user/1000
ln -snf /run/appine/wayland-0 /run/user/1000/wayland-0
(umask 0; mkdir -m 1777 -p /tmp/.X11-unix)
"#;
        let (status, out) = run_root_script(&machine, prep);
        assert_eq!(status, ExitStatus::Exited(0), "session prep failed:\n{out}");
        Self {
            machine,
            comp,
            sink,
        }
    }

    fn spawn_guiuser(&self, script: &str) -> GuestProc {
        let wrapped = format!(
            "export XDG_RUNTIME_DIR=/run/user/1000 WAYLAND_DISPLAY=wayland-0 XDG_SESSION_TYPE=wayland LANG=C.UTF-8; {script}"
        );
        let argv = [
            b"su".to_vec(),
            b"-s".to_vec(),
            b"/bin/sh".to_vec(),
            b"guiuser".to_vec(),
            b"-c".to_vec(),
            wrapped.into_bytes(),
        ];
        let env = [PATH.as_bytes().to_vec(), b"HOME=/home/guiuser".to_vec()];
        GuestProc::spawn(&self.machine, b"/bin/su", &argv, &env)
    }

    fn run_guiuser_ok(&self, script: &str, label: &str) -> String {
        self.spawn_guiuser(script).wait_ok(label)
    }

    fn poll_vsync<T>(
        &self,
        ts: &mut u32,
        timeout: Duration,
        mut check: impl FnMut(&SceneSnapshot) -> Option<T>,
    ) -> Option<T> {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            *ts += 16;
            self.comp.on_vsync(*ts);
            let snap = self.comp.snapshot();
            let result = check(&snap);
            if !snap.layers.is_empty() {
                self.comp.release_snapshot_buffers(&snap);
            }
            if result.is_some() {
                return result;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        None
    }

    fn poll_solid_frame(
        &self,
        ts: &mut u32,
        dims: (u32, u32),
        expected: [u8; 4],
        samples: &[(u32, u32)],
    ) -> bool {
        self.poll_vsync(ts, Duration::from_secs(15), |snap| {
            let f = (snap.layers.len() == 1).then(|| snap.render_rgba().expect("render frame"))?;
            let ok = (f.width, f.height) == dims
                && samples.iter().all(|&(x, y)| {
                    f.pixel(x, y)
                        .iter()
                        .zip(expected)
                        .all(|(&a, e)| a.abs_diff(e) <= 2)
                });
            ok.then_some(())
        })
        .is_some()
    }

    fn finish_and_assert_clean(self, label: &str, out: &str) {
        assert_machine_clean(&self.machine, label, out);
        let windows_left = self.comp.windows();
        drop(self.machine);
        self.comp.stop();
        assert!(
            windows_left.is_empty(),
            "{label}: expected empty window list after client exit, got {windows_left:?}"
        );
    }
}

fn frame_color_stats(frame: &RenderedFrame) -> (usize, usize) {
    let step_x = (frame.width / 100).max(1);
    let step_y = (frame.height / 100).max(1);
    let mut non_black = 0;
    let mut colors = HashSet::new();
    for y in (0..frame.height).step_by(step_y as usize) {
        for x in (0..frame.width).step_by(step_x as usize) {
            let [r, g, b, _] = frame.pixel(x, y);
            if r > 8 || g > 8 || b > 8 {
                non_black += 1;
                colors.insert(((r as u16 >> 4) << 8) | ((g as u16 >> 4) << 4) | (b as u16 >> 4));
            }
        }
    }
    (non_black, colors.len())
}

fn frame_diff_pixels(a: &RenderedFrame, b: &RenderedFrame) -> usize {
    if (a.width, a.height) != (b.width, b.height) {
        return (a.width * a.height).max(b.width * b.height) as usize;
    }
    a.rgba
        .chunks_exact(4)
        .zip(b.rgba.chunks_exact(4))
        .filter(|(pa, pb)| pa != pb)
        .count()
}

fn count_blue_dominant_pixels(frame: &RenderedFrame) -> usize {
    frame
        .rgba
        .chunks_exact(4)
        .filter(|px| px[2] > 100 && i32::from(px[2]) > i32::from(px[0]) + 40)
        .count()
}

fn press_key(comp: &Compositor, code: u32, ts: &mut u32) {
    *ts += 10;
    comp.key(code, true, *ts);
    *ts += 10;
    comp.key(code, false, *ts);
}

fn type_ascii_keys(comp: &Compositor, text: &str, ts: &mut u32) {
    for ch in text.chars() {
        let (code, shift) = ascii_char_to_evdev(ch)
            .unwrap_or_else(|| panic!("character {ch:?} has no evdev mapping"));
        if shift {
            comp.modifiers(MOD_SHIFT, 0, 0, 0);
        }
        press_key(comp, code, ts);
        if shift {
            comp.modifiers(0, 0, 0, 0);
        }
    }
}

// ---- Test 1: weston-simple-shm (Tier 0 + Tier 1) ----

#[test]
fn weston_simple_shm_renders_and_animates() {
    let Some((_guard, store)) = acquire_store("weston_simple_shm_renders_and_animates") else {
        return;
    };

    for tier in [Tier::Interpreter, Tier::Dbt] {
        let session = WaylandSession::start(store, tier, OutputConfig::new(400, 300, 120));
        let proc = session.spawn_guiuser("exec weston-simple-shm");

        assert!(
            session
                .sink
                .wait_for(Duration::from_secs(30), |s| s.windows.len() == 1),
            "tier {tier:?}: timed out waiting for weston-simple-shm window\noutput:\n{}",
            proc.output()
        );

        let snap1 = session.comp.snapshot();
        assert_eq!(snap1.layers.len(), 1, "tier {tier:?}: expected 1 layer");
        assert!(
            snap1.layers[0]
                .buffer
                .as_shm()
                .is_some_and(|shm| shm.is_zero_copy()),
            "tier {tier:?}: weston-simple-shm wl_shm pool should use zero-copy MAP_SHARED"
        );
        let mut last_gen = snap1.layers[0].buffer_generation;
        let frame1 = snap1.render_rgba().expect("render frame 1");
        let (non_black1, colors1) = frame_color_stats(&frame1);
        assert!(
            non_black1 > 500 && colors1 >= 5,
            "tier {tier:?}: expected colorful non-uniform frame, got non_black={non_black1} colors={colors1}"
        );
        let win_id = session.comp.windows()[0].id;
        session.comp.release_snapshot_buffers(&snap1);

        // Drive VSync ticks and verify frame-callback animation changes rendered pixels.
        let mut ts = 1000u32;
        let mut animated = false;
        for _ in 0..8 {
            ts += 16;
            session.comp.on_vsync(ts);
            assert!(
                session.sink.wait_for(Duration::from_secs(10), |_| {
                    let s = session.comp.snapshot();
                    s.layers.len() == 1 && s.layers[0].buffer_generation > last_gen
                }),
                "tier {tier:?}: weston-simple-shm did not commit next animated frame after vsync"
            );
            let snap = session.comp.snapshot();
            last_gen = snap.layers[0].buffer_generation;
            let rendered = snap.render_rgba().expect("render animated frame");
            session.comp.release_snapshot_buffers(&snap);
            if frame_diff_pixels(&frame1, &rendered) > 100 {
                animated = true;
                break;
            }
        }
        assert!(
            animated,
            "tier {tier:?}: weston-simple-shm pixels did not animate across VSync frames"
        );

        session.comp.close_window(win_id);
        assert!(
            session
                .sink
                .wait_for(Duration::from_secs(10), |s| s.windows.is_empty()),
            "tier {tier:?}: weston-simple-shm did not close window after xdg_toplevel.close"
        );
        let out = proc.wait_ok(&format!("tier {tier:?}: weston-simple-shm"));
        session.finish_and_assert_clean(&format!("weston-simple-shm ({tier:?})"), &out);
    }
}

// ---- Test 2: wl-copy + wl-paste clipboard round-trip (Tier 0 + Tier 1) ----

#[test]
fn wl_clipboard_round_trip() {
    let Some((_guard, store)) = acquire_store("wl_clipboard_round_trip") else {
        return;
    };

    for tier in [Tier::Interpreter, Tier::Dbt] {
        let session = WaylandSession::start(store, tier, OutputConfig::new(400, 300, 120));

        // 1. Host -> Guest.
        let host_text = "Host->Guest Appine Wayland 剪贴板 2026";
        session.comp.set_host_clipboard(Some(host_text.to_owned()));
        let paste_out = session.run_guiuser_ok(
            "exec wl-paste --no-newline",
            &format!("tier {tier:?}: wl-paste (host->guest)"),
        );
        assert_eq!(
            paste_out.trim_end_matches('\r'),
            host_text,
            "tier {tier:?}: wl-paste returned unexpected host clipboard text"
        );

        // 2. Guest -> Host.
        let guest_text = "Guest->Host Appine Clipboard 世界 42";
        let copy_proc = session.spawn_guiuser(&format!("exec wl-copy --foreground '{guest_text}'"));
        assert!(
            session.sink.wait_for(Duration::from_secs(20), |s| {
                s.guest_clipboards.iter().any(|c| c == guest_text)
            }),
            "tier {tier:?}: timed out waiting for DisplaySink::on_guest_clipboard\noutput:\n{}",
            copy_proc.output()
        );

        // 3. Guest -> Guest while wl-copy owns the selection.
        let g2g_out = session.run_guiuser_ok(
            "exec wl-paste --no-newline",
            &format!("tier {tier:?}: wl-paste (guest->guest)"),
        );
        assert_eq!(
            g2g_out.trim_end_matches('\r'),
            guest_text,
            "tier {tier:?}: guest->guest clipboard mismatch"
        );

        // 4. Replace selection from host -> wl_data_source.cancelled -> wl-copy exits cleanly.
        session
            .comp
            .set_host_clipboard(Some("replacement-selection".to_owned()));
        let copy_out = copy_proc.wait_ok(&format!("tier {tier:?}: wl-copy cancellation"));
        assert!(
            session
                .sink
                .wait_for(Duration::from_secs(5), |s| s.windows.is_empty()),
            "tier {tier:?}: expected no lingering wl-clipboard windows"
        );

        let combined = format!("{paste_out}\n{g2g_out}\n{copy_out}");
        session.finish_and_assert_clean(&format!("wl-clipboard ({tier:?})"), &combined);
    }
}

// ---- Test 3: foot terminal (xdg-shell, SSD, fractional scale, XKB keyboard + IME, close) ----

#[test]
fn foot_terminal_input_rendering_and_close() {
    let Some((_guard, store)) = acquire_store("foot_terminal_input_rendering_and_close") else {
        return;
    };

    // 960x600 physical @ 2.0x (scale_120=240) -> 480x300 logical, exercising wp_fractional_scale_v1.
    let session = WaylandSession::start(store, Tier::Dbt, OutputConfig::new(960, 600, 240));
    let script = r#"
set -eu
rm -f /tmp/foot-ev.fifo
mkfifo /tmp/foot-ev.fifo
exec 3<>/tmp/foot-ev.fifo
(while IFS= read -r ev <&3; do printf '%s\n' "$ev"; [ "$ev" = "FOOT_EOF" ] && break; done) &
ev_pid=$!
set +e
foot -T "Headless Foot" -f 'DejaVu Sans Mono:size=14' -- /bin/sh -c '
    stty -echo
    spid=""
    trap '\''kill "$spid" 2>/dev/null || true; exit 0'\'' HUP TERM
    printf "FOOT_READY\n" >> /tmp/foot-ev.fifo
    IFS= read -r line
    printf "\033[44;37m  APPINE WAYLAND FOOT OK  \033[0m\n"
    printf "\033[42;30m  LINE: %s  \033[0m\n" "$line"
    printf "\033[44;37m  APPINE WAYLAND FOOT OK  \033[0m\n"
    printf "\033[44;37m  APPINE WAYLAND FOOT OK  \033[0m\n"
    printf "\033[44;37m  APPINE WAYLAND FOOT OK  \033[0m\n"
    printf "FOOT_GOT:%s\n" "$line" >> /tmp/foot-ev.fifo
    sleep 60 &
    spid=$!
    wait "$spid" 2>/dev/null || true
'
rc=$?
set -e
printf "FOOT_EOF\n" >&3
exec 3>&-
wait "$ev_pid" 2>/dev/null || true
exit "$rc"
"#;

    let proc = session.spawn_guiuser(script);
    assert!(
        session.sink.wait_for(Duration::from_secs(30), |s| {
            s.windows.len() == 1
                && s.windows[0].app_id == "foot"
                && s.windows[0].title == "Headless Foot"
        }),
        "timed out waiting for foot window map\nwindows={:?}\noutput:\n{}",
        session.comp.windows(),
        proc.output()
    );
    assert!(
        proc.wait_output("FOOT_READY", Duration::from_secs(20)),
        "timed out waiting for foot inner shell ready\noutput:\n{}",
        proc.output()
    );
    assert!(
        session
            .sink
            .wait_for(Duration::from_secs(10), |s| s.ime_active),
        "expected foot to enable zwp_text_input_v3\noutput:\n{}",
        proc.output()
    );

    let snap1 = session.comp.snapshot();
    assert_eq!(snap1.layers.len(), 1);
    let gen1 = snap1.layers[0].buffer_generation;
    let frame1 = snap1.render_rgba().expect("render initial foot frame");
    assert_eq!((frame1.width, frame1.height), (480, 300));
    let win_id = session.comp.windows()[0].id;
    session.comp.release_snapshot_buffers(&snap1);
    session.comp.on_vsync(1000);

    // Send ASCII via wl_keyboard (XKB evdev) + UTF-8 via zwp_text_input_v3 IME + Enter.
    let mut ts = 2000u32;
    type_ascii_keys(&session.comp, "Hi Appine ", &mut ts);
    assert!(
        session.comp.ime_commit("你好"),
        "expected zwp_text_input_v3 ime_commit to succeed on focused foot"
    );
    ts += 10;
    press_key(&session.comp, KEY_ENTER, &mut ts);

    assert!(
        proc.wait_output("FOOT_GOT:Hi Appine 你好", Duration::from_secs(15)),
        "foot did not receive expected keyboard + IME input\noutput:\n{}",
        proc.output()
    );

    let updated = session.poll_vsync(&mut ts, Duration::from_secs(15), |snap| {
        if snap.layers.len() == 1 && snap.layers[0].buffer_generation > gen1 {
            let f = snap.render_rgba().expect("render updated foot frame");
            if frame_diff_pixels(&frame1, &f) > 500 && count_blue_dominant_pixels(&f) > 500 {
                return Some(());
            }
        }
        None
    });
    assert!(
        updated.is_some(),
        "foot screen pixels did not update with colored banner after input\noutput:\n{}",
        proc.output()
    );

    session.comp.close_window(win_id);
    assert!(
        session
            .sink
            .wait_for(Duration::from_secs(15), |s| s.windows.is_empty()),
        "foot did not exit cleanly after xdg_toplevel.close\noutput:\n{}",
        proc.output()
    );
    let out = proc.wait_ok("foot");
    session.finish_and_assert_clean("foot", &out);
}

// ---- Test 4: rootful Xwayland + xsetroot + dynamic set_output resize ----

#[test]
fn xwayland_rootful_xsetroot_and_resize() {
    let Some((_guard, store)) = acquire_store("xwayland_rootful_xsetroot_and_resize") else {
        return;
    };

    let session = WaylandSession::start(store, Tier::Dbt, OutputConfig::new(400, 300, 120));
    let script = r##"
set -eu
exec /usr/local/bin/appine-x11 /bin/sh -c '
    set -eu
    xsetroot -solid "#1e64ff"
    printf "X11_RES1:%s\n" "$(xrandr --current | grep current)"
    IFS= read -r _go1
    xsetroot -solid "#22cc44"
    printf "X11_RES2:%s\n" "$(xrandr --current | grep current)"
    IFS= read -r _go2
'
"##;

    let proc = session.spawn_guiuser(script);
    assert!(
        session
            .sink
            .wait_for(Duration::from_secs(30), |s| s.windows.len() == 1),
        "timed out waiting for rootful Xwayland window\noutput:\n{}",
        proc.output()
    );
    assert!(
        proc.wait_output("X11_RES1:", Duration::from_secs(20)),
        "timed out waiting for X11_RES1\noutput:\n{}",
        proc.output()
    );

    let mut ts = 1000u32;
    assert!(
        session.poll_solid_frame(
            &mut ts,
            (400, 300),
            [0x1e, 0x64, 0xff, 0xff],
            &[(50, 50), (200, 150), (350, 250)],
        ),
        "Xwayland did not render solid #1e64ff blue at 400x300\noutput:\n{}",
        proc.output()
    );
    let out_before = proc.output();
    assert!(
        out_before.contains("current 400 x 300"),
        "expected initial xrandr resolution 400 x 300, got:\n{out_before}"
    );

    session.comp.set_output(OutputConfig::new(560, 360, 120));
    let resized = session.poll_vsync(&mut ts, Duration::from_secs(15), |snap| {
        (snap.layers.len() == 1
            && snap.layers[0].buffer.width() == 560
            && snap.layers[0].buffer.height() == 360)
            .then_some(())
    });
    assert!(
        resized.is_some(),
        "Xwayland did not commit a resized 560x360 buffer after set_output\noutput:\n{}",
        proc.output()
    );

    proc.write(b"go\n");
    assert!(
        proc.wait_output("X11_RES2:", Duration::from_secs(15)),
        "timed out waiting for X11_RES2\noutput:\n{}",
        proc.output()
    );

    assert!(
        session.poll_solid_frame(
            &mut ts,
            (560, 360),
            [0x22, 0xcc, 0x44, 0xff],
            &[(50, 50), (280, 180), (500, 310)],
        ),
        "Xwayland did not render solid #22cc44 green at resized 560x360\noutput:\n{}",
        proc.output()
    );
    let out_after = proc.output();
    assert!(
        out_after.contains("current 560 x 360"),
        "expected resized xrandr resolution 560 x 360, got:\n{out_after}"
    );

    proc.write(b"exit\n");
    let out = proc.wait_ok("appine-x11 Xwayland");
    assert!(
        session
            .sink
            .wait_for(Duration::from_secs(10), |s| s.windows.is_empty()),
        "expected Xwayland window removed after exit\noutput:\n{out}"
    );
    session.finish_and_assert_clean("xwayland", &out);
}
