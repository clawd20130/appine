//! End-to-end guest integration tests for the kernel-native Wayland `AF_UNIX` bridge
//! (`/run/appine/wayland-0`), `SCM_RIGHTS` descriptor translation, `Pipe` external sources,
//! `ppoll`/`epoll` (LT + ET), UID 1000 access, and `SIGKILL` cleanup across Tier 0 and Tier 1.
#![cfg(all(target_os = "linux", target_arch = "aarch64"))]

use std::collections::VecDeque;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use appine_kernel::display::{DisplayBackend, DisplayConnection, HostFd, HostMessage};
use appine_kernel::errno::Errno;
use appine_kernel::{ExitStatus, Machine, MachineOptions, Stdio, Tier};

const PATH: &str = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
const TIERS: [Tier; 2] = [Tier::Interpreter, Tier::Dbt];

const POLLIN: i16 = 0x001;
const POLLOUT: i16 = 0x004;
const POLLHUP: i16 = 0x010;
const POLLRDNORM: i16 = 0x040;
const POLLWRNORM: i16 = 0x100;
const POLLRDHUP: i16 = 0x2000;

fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---- Test protocol mock backend ----

struct ConnInner {
    rx: VecDeque<HostMessage>,
    peer_eof: bool,
    closed: bool,
}

struct TestDisplayConn {
    peer_uid: u32,
    peer_gid: u32,
    inner: Mutex<ConnInner>,
    wake: OwnedFd,
    in_gen: AtomicU64,
    out_gen: AtomicU64,
    backend: Arc<TestDisplayBackend>,
}

struct TestDisplayBackend {
    shutdown_count: AtomicUsize,
    primary_conn: Mutex<Option<Arc<TestDisplayConn>>>,
    killme_conn: Mutex<Option<Arc<TestDisplayConn>>>,
    killme_closed: Arc<(Mutex<bool>, Condvar)>,
    saw_uid1000: AtomicBool,
}

impl TestDisplayBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            shutdown_count: AtomicUsize::new(0),
            primary_conn: Mutex::new(None),
            killme_conn: Mutex::new(None),
            killme_closed: Arc::new((Mutex::new(false), Condvar::new())),
            saw_uid1000: AtomicBool::new(false),
        })
    }
}

impl TestDisplayConn {
    fn signal_wake(&self) {
        let _ = appine_hal::write(self.wake.as_raw_fd(), &1u64.to_ne_bytes());
    }

    fn push(&self, data: &[u8], fds: Vec<HostFd>) {
        let mut s = lock_unpoisoned(&self.inner);
        s.rx.push_back(HostMessage {
            data: data.to_vec(),
            fds,
        });
        self.in_gen.fetch_add(1, Ordering::AcqRel);
        drop(s);
        self.signal_wake();
    }

    fn set_eof(&self) {
        let mut s = lock_unpoisoned(&self.inner);
        s.peer_eof = true;
        self.in_gen.fetch_add(1, Ordering::AcqRel);
        drop(s);
        self.signal_wake();
    }
}

struct BackendHandle(Arc<TestDisplayBackend>);

impl DisplayBackend for BackendHandle {
    fn accept(
        &self,
        peer_uid: u32,
        peer_gid: u32,
        _peer_pid: i32,
    ) -> Result<Arc<dyn DisplayConnection>, Errno> {
        if peer_uid == 1000 && peer_gid == 1000 {
            self.0.saw_uid1000.store(true, Ordering::Release);
        }
        let conn = Arc::new(TestDisplayConn {
            peer_uid,
            peer_gid,
            inner: Mutex::new(ConnInner {
                rx: VecDeque::new(),
                peer_eof: false,
                closed: false,
            }),
            wake: appine_hal::eventfd_nonblock().map_err(Errno)?,
            in_gen: AtomicU64::new(0),
            out_gen: AtomicU64::new(0),
            backend: Arc::clone(&self.0),
        });
        let mut primary = lock_unpoisoned(&self.0.primary_conn);
        if primary.is_none() {
            *primary = Some(Arc::clone(&conn));
        } else {
            *lock_unpoisoned(&self.0.killme_conn) = Some(Arc::clone(&conn));
        }
        Ok(conn)
    }

    fn shutdown(&self) {
        self.0.shutdown_count.fetch_add(1, Ordering::SeqCst);
        if let Some(c) = lock_unpoisoned(&self.0.primary_conn).as_ref() {
            c.set_eof();
        }
        if let Some(c) = lock_unpoisoned(&self.0.killme_conn).as_ref() {
            c.set_eof();
        }
    }
}

impl DisplayConnection for TestDisplayConn {
    fn send(&self, data: &[u8], fds: &mut Vec<HostFd>) -> Result<usize, Errno> {
        let taken = std::mem::take(fds);
        match data {
            b"MEMFD" => {
                assert_eq!(self.peer_uid, 1000);
                assert_eq!(self.peer_gid, 1000);
                assert_eq!(taken.len(), 1);
                let HostFd::PinnedMemfd(mfd, _guard) = taken.into_iter().next().unwrap() else {
                    panic!("expected HostFd::PinnedMemfd");
                };
                // Verify guest-written pattern via host mmap (zero-copy).
                let mapping = appine_hal::map_file_read_only(mfd.as_raw_fd(), 0, 4096).unwrap();
                let bytes = unsafe { std::slice::from_raw_parts(mapping.ptr.as_ptr(), 4096) };
                for (i, &b) in bytes.iter().enumerate() {
                    assert_eq!(b, ((i * 37) & 0xff) as u8, "memfd mismatch at {i}");
                }
                unsafe { appine_hal::unmap(mapping.base, mapping.len) };

                // Send back a host-created keymap memfd.
                let km = appine_hal::memfd(c"test-keymap").unwrap();
                let km_text = b"xkb_keymap { xkb_keycodes \"evdev\" {}; };\n";
                assert_eq!(
                    appine_hal::write(km.as_raw_fd(), km_text),
                    Ok(km_text.len())
                );
                appine_hal::lseek(km.as_raw_fd(), 0, 0).unwrap();
                let owned: OwnedFd = km.into();
                self.push(b"KEYMAP", vec![HostFd::Memfd(owned)]);
            }
            b"PASTE" => {
                assert_eq!(taken.len(), 1);
                let HostFd::Pipe(host_write) = taken.into_iter().next().unwrap() else {
                    panic!("expected HostFd::Pipe");
                };
                // Stream 128 KiB from a background host thread and close for EOF.
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(10));
                    let mut payload = vec![0u8; 131_072];
                    for (i, b) in payload.iter_mut().enumerate() {
                        *b = ((i * 13 + 7) & 0xff) as u8;
                    }
                    let mut off = 0;
                    while off < payload.len() {
                        let mut pfd = [(host_write.as_raw_fd(), POLLOUT, 0)];
                        appine_hal::poll(&mut pfd, Some(Duration::from_secs(5))).unwrap();
                        match appine_hal::write(host_write.as_raw_fd(), &payload[off..]) {
                            Ok(n) => off += n,
                            Err(e) if e == Errno::EAGAIN.0 => continue,
                            Err(e) => panic!("host paste write failed: {e}"),
                        }
                    }
                    drop(host_write);
                });
            }
            b"COPY" => {
                let (host_read, host_write) = appine_hal::pipe_nonblock().unwrap();
                self.push(b"COPYFD", vec![HostFd::Pipe(host_write)]);
                let primary = Arc::clone(
                    lock_unpoisoned(&self.backend.primary_conn)
                        .as_ref()
                        .unwrap(),
                );
                std::thread::spawn(move || {
                    let mut got = Vec::with_capacity(131_072);
                    let mut buf = [0u8; 8192];
                    loop {
                        let mut pfd = [(host_read.as_raw_fd(), POLLIN, 0)];
                        appine_hal::poll(&mut pfd, Some(Duration::from_secs(5))).unwrap();
                        match appine_hal::read(host_read.as_raw_fd(), &mut buf) {
                            Ok(0) => break,
                            Ok(n) => got.extend_from_slice(&buf[..n]),
                            Err(e) if e == Errno::EAGAIN.0 => continue,
                            Err(e) => panic!("host copy read failed: {e}"),
                        }
                    }
                    assert_eq!(got.len(), 131_072);
                    for (i, &b) in got.iter().enumerate() {
                        assert_eq!(b, ((i * 29 + 3) & 0xff) as u8, "copy byte mismatch at {i}");
                    }
                    primary.push(b"COPYOK", Vec::new());
                });
            }
            b"POLL" => {
                let primary = Arc::clone(
                    lock_unpoisoned(&self.backend.primary_conn)
                        .as_ref()
                        .unwrap(),
                );
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(15));
                    primary.push(b"P1", Vec::new());
                });
            }
            b"ETGO" => {
                let primary = Arc::clone(
                    lock_unpoisoned(&self.backend.primary_conn)
                        .as_ref()
                        .unwrap(),
                );
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(15));
                    primary.push(b"P2XX", Vec::new());
                });
            }
            b"ET2" => {
                let primary = Arc::clone(
                    lock_unpoisoned(&self.backend.primary_conn)
                        .as_ref()
                        .unwrap(),
                );
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_millis(15));
                    primary.push(b"P3", Vec::new());
                });
            }
            b"KILLME" => {
                let primary = Arc::clone(
                    lock_unpoisoned(&self.backend.primary_conn)
                        .as_ref()
                        .unwrap(),
                );
                primary.push(b"ARMED!", Vec::new());
            }
            b"CHK" => {
                let primary = Arc::clone(
                    lock_unpoisoned(&self.backend.primary_conn)
                        .as_ref()
                        .unwrap(),
                );
                let closed_signal = Arc::clone(&self.backend.killme_closed);
                std::thread::spawn(move || {
                    let (lock, cvar) = &*closed_signal;
                    let mut closed = lock_unpoisoned(lock);
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while !*closed {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        let (g, _) = cvar.wait_timeout(closed, rem).unwrap();
                        closed = g;
                    }
                    assert!(
                        *closed,
                        "expected SIGKILLed child DisplayConnection::close()"
                    );
                    primary.push(b"CLOSED", Vec::new());
                });
            }
            other => panic!(
                "unexpected guest message: {:?}",
                String::from_utf8_lossy(other)
            ),
        }
        Ok(data.len())
    }

    fn recv(&self, max_bytes: usize, max_fds: usize) -> Result<HostMessage, Errno> {
        let mut s = lock_unpoisoned(&self.inner);
        let Some(front) = s.rx.front_mut() else {
            return if s.peer_eof {
                Ok(HostMessage::default())
            } else {
                Err(Errno::EAGAIN)
            };
        };
        let n = front.data.len().min(max_bytes);
        let data: Vec<u8> = front.data.drain(..n).collect();
        let nfds = front.fds.len().min(max_fds);
        let fds: Vec<HostFd> = front.fds.drain(..nfds).collect();
        if front.data.is_empty() && front.fds.is_empty() {
            s.rx.pop_front();
        }
        Ok(HostMessage { data, fds })
    }

    fn readiness(&self) -> i16 {
        let s = lock_unpoisoned(&self.inner);
        let mut ev = 0;
        if !s.rx.is_empty() {
            ev |= POLLIN | POLLRDNORM;
        }
        if s.peer_eof {
            ev |= POLLIN | POLLRDNORM | POLLRDHUP | POLLHUP;
        } else {
            ev |= POLLOUT | POLLWRNORM;
        }
        ev
    }

    fn wake_raw_fd(&self) -> Option<i32> {
        Some(self.wake.as_raw_fd())
    }

    fn drain_wake(&self) -> bool {
        let mut buf = [0u8; 8];
        match appine_hal::read(self.wake.as_raw_fd(), &mut buf) {
            Ok(8) => u64::from_ne_bytes(buf) != 0,
            _ => false,
        }
    }

    fn wake_gen(&self) -> [u64; 2] {
        [
            self.in_gen.load(Ordering::Acquire),
            self.out_gen.load(Ordering::Acquire),
        ]
    }

    fn shutdown_dir(&self, _read: bool, _write: bool) {}

    fn close(&self) {
        let mut s = lock_unpoisoned(&self.inner);
        s.closed = true;
        drop(s);
        let is_killme = lock_unpoisoned(&self.backend.killme_conn)
            .as_ref()
            .is_some_and(|c| std::ptr::eq(Arc::as_ptr(c), self as *const _));
        if is_killme {
            let (lock, cvar) = &*self.backend.killme_closed;
            *lock_unpoisoned(lock) = true;
            cvar.notify_all();
        }
        self.signal_wake();
    }
}

// ---- Test harness ----

fn output(name: &str) -> (PathBuf, PathBuf) {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let tmp = dir.join(format!("display-{name}.{}.{n}", std::process::id()));
    (dir.join(format!("display-{name}")), tmp)
}

fn build_c_guest(name: &str) -> Option<PathBuf> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/guest")
        .join(format!("{name}.c"));
    let (out, tmp) = output(name);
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
        eprintln!("skipping {name}: musl-gcc not found");
        return None;
    };
    assert!(status.success(), "compiling {} failed", src.display());
    std::fs::rename(&tmp, &out).unwrap();
    Some(out)
}

fn display_guest_bytes() -> Option<&'static [u8]> {
    static BYTES: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    BYTES
        .get_or_init(|| build_c_guest("display").map(|p| std::fs::read(p).unwrap()))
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

fn run_display_guest(
    program_bytes: &[u8],
    mode: &str,
    tier: Tier,
    backend: Option<Arc<TestDisplayBackend>>,
) -> (ExitStatus, String) {
    let store = make_empty_store(&format!("display-{mode}-{tier:?}"));
    appine_kernel::write_file(store.path(), "/display", program_bytes, 0o755, true, 0, 0).unwrap();

    let options = MachineOptions {
        tier,
        native_guest: None,
        rootfs: Some(store.path().to_path_buf()),
        memory_limit: None,
        low_port_offset: None,
        always_map_low_ports: false,
        exception_trace: false,
    };
    let display: Option<Arc<dyn DisplayBackend>> = backend
        .as_ref()
        .map(|b| Arc::new(BackendHandle(Arc::clone(b))) as Arc<dyn DisplayBackend>);
    let machine = Machine::start_with_devices(&options, None, None, display).unwrap();
    let console = machine.open_console(24, 120).unwrap();
    let argv = [b"display".to_vec(), mode.as_bytes().to_vec()];
    let env = [PATH.as_bytes().to_vec()];
    let pid = machine
        .spawn(b"/display", &argv, &env, Stdio::Console(console))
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

#[test]
fn display_socket_absent_when_disabled() {
    let Some(bytes) = display_guest_bytes() else {
        return;
    };
    for tier in TIERS {
        let (status, text) = run_display_guest(bytes, "disabled", tier, None);
        assert_eq!(status, ExitStatus::Exited(0), "tier {tier:?}:\n{text}");
        assert!(
            text.ends_with("all ok\r\n") || text.ends_with("all ok\n"),
            "tier {tier:?}:\n{text}"
        );
    }
}

#[test]
fn display_host_bridge_end_to_end() {
    let Some(bytes) = display_guest_bytes() else {
        return;
    };
    for tier in TIERS {
        let backend = TestDisplayBackend::new();
        let (status, text) = run_display_guest(bytes, "bridge", tier, Some(Arc::clone(&backend)));
        assert_eq!(status, ExitStatus::Exited(0), "tier {tier:?}:\n{text}");
        assert!(
            text.ends_with("all ok\r\n") || text.ends_with("all ok\n"),
            "tier {tier:?}:\n{text}"
        );
        assert!(backend.saw_uid1000.load(Ordering::Acquire));
        assert!(backend.shutdown_count.load(Ordering::SeqCst) >= 1);
    }
}
