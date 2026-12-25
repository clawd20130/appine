//! End-to-end guest Wayland compositor integration tests running `tests/guest/wayland_shm.c`
//! under `appine-kernel` + `appine-wayland` (`Compositor`) + `MockDisplaySink` across Tier 0 and
//! Tier 1.
#![cfg(all(target_os = "linux", target_arch = "aarch64"))]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use appine_kernel::display::DisplayBackend;
use appine_kernel::{ExitStatus, Machine, MachineOptions, Stdio, Tier};
use appine_wayland::{Compositor, DisplaySink, OutputConfig, Rect, WindowSummary};

const PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const TIERS: [Tier; 2] = [Tier::Interpreter, Tier::Dbt];

// ---- Mock host DisplaySink with condition-variable notifications ----

struct SinkState {
    frame_count: usize,
    windows: Vec<WindowSummary>,
    active_id: Option<u64>,
}

struct TestSink {
    inner: Mutex<SinkState>,
    cvar: Condvar,
}

impl TestSink {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(SinkState {
                frame_count: 0,
                windows: Vec::new(),
                active_id: None,
            }),
            cvar: Condvar::new(),
        })
    }

    fn wait_for<F>(&self, timeout: Duration, mut pred: F) -> bool
    where
        F: FnMut(&SinkState) -> bool,
    {
        let deadline = Instant::now() + timeout;
        let mut s = self.inner.lock().unwrap();
        while !pred(&s) {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return false;
            }
            let (g, _) = self.cvar.wait_timeout(s, rem).unwrap();
            s = g;
        }
        true
    }
}

impl DisplaySink for TestSink {
    fn request_frame(&self) {
        let mut s = self.inner.lock().unwrap();
        s.frame_count += 1;
        self.cvar.notify_all();
    }

    fn on_windows_changed(&self, windows: Vec<WindowSummary>, active_id: Option<u64>) {
        let mut s = self.inner.lock().unwrap();
        s.windows = windows;
        s.active_id = active_id;
        self.cvar.notify_all();
    }

    fn on_ime_state(&self, _active: bool, _cursor_rect: Option<Rect>) {}

    fn on_guest_clipboard(&self, _text: String) {}
}

// ---- Guest build & empty store helpers ----

fn output(name: &str) -> (PathBuf, PathBuf) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let tmp = dir.join(format!("wayland-{name}.{}.{n}", std::process::id()));
    (dir.join(format!("wayland-{name}")), tmp)
}

fn build_wayland_guest() -> Option<&'static [u8]> {
    static BYTES: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    BYTES
        .get_or_init(|| {
            let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/guest/wayland_shm.c");
            let (out, tmp) = output("wayland_shm");
            let status = Command::new("musl-gcc")
                .args(["-static", "-O2", "-Wall", "-Wextra", "-Werror", "-o"])
                .arg(&tmp)
                .arg(&src)
                .status();
            let Ok(status) = status else {
                assert!(
                    std::env::var_os("APPINE_REQUIRE_MUSL").is_none_or(|v| v != "1"),
                    "musl-gcc not found; install musl-tools"
                );
                eprintln!("skipping wayland_shm: musl-gcc not found");
                return None;
            };
            assert!(status.success(), "compiling {} failed", src.display());
            std::fs::rename(&tmp, &out).unwrap();
            Some(std::fs::read(&out).unwrap())
        })
        .as_deref()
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

#[test]
fn wayland_shm_guest_end_to_end() {
    let Some(bytes) = build_wayland_guest() else {
        return;
    };

    for tier in TIERS {
        let store = make_empty_store(&format!("wayland-{tier:?}"));
        appine_kernel::write_file(store.path(), "/wayland_shm", bytes, 0o755, true, 0, 0).unwrap();

        let sink = TestSink::new();
        // 240x160 physical @ 2.0x (scale_120=240) -> 120x80 logical.
        let comp = Compositor::new(OutputConfig::new(240, 160, 240), sink.clone());
        let display: Arc<dyn DisplayBackend> = comp.clone();

        let options = MachineOptions {
            tier,
            native_guest: None,
            rootfs: Some(store.path().to_path_buf()),
            memory_limit: None,
            low_port_offset: None,
            always_map_low_ports: false,
            exception_trace: false,
        };
        let machine = Machine::start_with_devices(&options, None, None, Some(display)).unwrap();
        let console = machine.open_console(24, 120).unwrap();
        let argv = [b"wayland_shm".to_vec()];
        let env = [PATH.as_bytes().to_vec()];
        let pid = machine
            .spawn(b"/wayland_shm", &argv, &env, Stdio::Console(console))
            .unwrap();

        // Wait for Frame 1: window mapped with 120x80 4-quadrant RGBA output.
        assert!(
            sink.wait_for(Duration::from_secs(10), |s| {
                s.windows.len() == 1 && s.windows[0].title == "Guest SHM"
            }),
            "tier {tier:?}: timed out waiting for guest window map"
        );
        let snap1 = comp.snapshot();
        assert_eq!(snap1.layers.len(), 1);
        assert!(
            snap1.layers[0]
                .buffer
                .as_shm()
                .is_some_and(|shm| shm.is_zero_copy()),
            "tier {tier:?}: guest memfd wl_shm pool must use kernel-guarded zero-copy MAP_SHARED"
        );
        assert_eq!(
            snap1.layers[0]
                .buffer
                .as_shm()
                .and_then(|shm| shm.try_with_mapped_bytes(|b| b.len())),
            Some(Ok(120 * 80 * 4)),
            "tier {tier:?}: try_with_mapped_bytes must expose full mapped buffer slice"
        );
        assert_eq!(
            snap1.layers[0].damage_bounds(),
            Some(Rect::new(0, 0, 120, 80))
        );
        let gen1 = snap1.layers[0].buffer_generation;
        let frame1 = snap1.render_rgba().unwrap();
        assert_eq!((frame1.width, frame1.height), (120, 80));
        assert_eq!(frame1.pixel(15, 15), [255, 0, 0, 255], "top-left red");
        assert_eq!(frame1.pixel(90, 15), [0, 255, 0, 255], "top-right green");
        assert_eq!(frame1.pixel(15, 60), [0, 0, 255, 255], "bottom-left blue");
        assert_eq!(
            frame1.pixel(90, 60),
            [255, 255, 255, 255],
            "bottom-right white"
        );

        // Release frame 1 buffer + drive VSync so guest proceeds to frame 2.
        let win_id = comp.windows()[0].id;
        comp.release_snapshot_buffers(&snap1);
        comp.on_vsync(1000);

        // Wait for Frame 2: reused buffer with partial damage rect (10, 12, 16, 12) + yellow patch.
        assert!(
            sink.wait_for(Duration::from_secs(10), |_| {
                let s = comp.snapshot();
                s.layers.len() == 1 && s.layers[0].buffer_generation > gen1
            }),
            "tier {tier:?}: timed out waiting for guest frame 2"
        );
        let snap2 = comp.snapshot();
        assert_eq!(
            snap2.layers[0].damage_bounds(),
            Some(Rect::new(10, 12, 16, 12)),
            "tier {tier:?}: expected exact partial damage rect"
        );
        let gen2 = snap2.layers[0].buffer_generation;
        let frame2 = snap2.render_rgba().unwrap();
        assert_eq!(
            frame2.pixel(15, 15),
            [255, 255, 0, 255],
            "yellow damage patch"
        );
        assert_eq!(frame2.pixel(5, 5), [255, 0, 0, 255], "undamaged red corner");
        comp.release_snapshot_buffers(&snap2);

        // Resize virtual output to 320x200 @ 2.0x -> 160x100 logical and wait for Frame 3!
        comp.set_output(OutputConfig::new(320, 200, 240));
        assert!(
            sink.wait_for(Duration::from_secs(10), |_| {
                let s = comp.snapshot();
                s.layers.len() == 1
                    && s.layers[0].buffer_generation > gen2
                    && s.layers[0].buffer.width() == 160
                    && s.layers[0].buffer.height() == 100
            }),
            "tier {tier:?}: timed out waiting for resized 160x100 frame 3"
        );
        let snap3 = comp.snapshot();
        let frame3 = snap3.render_rgba().unwrap();
        assert_eq!((frame3.width, frame3.height), (160, 100));
        assert_eq!(
            frame3.pixel(80, 50),
            [0, 255, 255, 255],
            "resized cyan frame"
        );
        comp.release_snapshot_buffers(&snap3);

        // Send xdg_toplevel.close and verify clean guest exit + window removal!
        comp.close_window(win_id);
        let text = read_console_all(&machine, console);
        let status = machine.wait(pid);
        assert!(
            sink.wait_for(Duration::from_secs(5), |s| s.windows.is_empty()),
            "tier {tier:?}: expected window list empty after guest disconnect"
        );

        let kills = machine.take_kills();
        let _ = machine.close_console(console);
        drop(machine);

        assert!(
            kills.is_empty(),
            "tier {tier:?}: unexpected kernel kills: {kills:?}\noutput:\n{text}"
        );
        assert_eq!(status, ExitStatus::Exited(0), "tier {tier:?}:\n{text}");
        assert!(
            text.ends_with("all ok\r\n") || text.ends_with("all ok\n"),
            "tier {tier:?}:\n{text}"
        );
    }
}
