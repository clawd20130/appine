//! Unit tests for the kernel-native host display `AF_UNIX` bridge (`/run/appine/wayland-0`),
//! `SCM_RIGHTS` descriptor translation, `Pipe` external sources, and `poll`/`epoll` integration.

use std::collections::VecDeque;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{fs, mem, poll, unix};
use crate::cell::RefCell;
use crate::display::{DisplayBackend, DisplayConnection, HostFd, HostMessage};
use crate::errno::Errno;
use crate::fd::{FileKind, OpenFile, oflags};
use crate::kernel::{Cx, INIT, Kernel, Shared};
use crate::net::{AF_UNIX, SOCK_STREAM, Socket};
use crate::pipe::{PIPE_CAPACITY, PipeEnd};
use crate::process::{ThreadGroup, Tier};
use crate::signal::SigHandlers;
use crate::uaccess::UserSlice;
use crate::unix::{Name, Ucred, UnixSocket};
use crate::vfs::Vfs;
use crate::vfs::store::{Store, mode};

const POLLIN: i16 = 0x001;
const POLLOUT: i16 = 0x004;
const POLLHUP: i16 = 0x010;
const POLLRDNORM: i16 = 0x040;
const POLLWRNORM: i16 = 0x100;
const POLLRDHUP: i16 = 0x2000;

const SOL_SOCKET: i32 = 1;
const SO_PEERCRED: i32 = 17;
const SO_ACCEPTCONN: i32 = 30;
const SCM_RIGHTS: i32 = 1;
const CMSG_HDR: usize = 16;

struct MockConnState {
    tx_chunks: VecDeque<(Vec<u8>, Vec<HostFd>)>,
    rx_chunks: VecDeque<HostMessage>,
    tx_limit: Option<usize>,
    tx_bytes: usize,
    peer_eof: bool,
    guest_shut_rd: bool,
    guest_shut_wr: bool,
    closed: bool,
}

struct MockDisplayConnection {
    peer_uid: u32,
    peer_gid: u32,
    peer_pid: i32,
    state: Mutex<MockConnState>,
    wake: OwnedFd,
    in_gen: AtomicU64,
    out_gen: AtomicU64,
}

impl MockDisplayConnection {
    fn new(peer_uid: u32, peer_gid: u32, peer_pid: i32) -> Arc<Self> {
        Arc::new(Self {
            peer_uid,
            peer_gid,
            peer_pid,
            state: Mutex::new(MockConnState {
                tx_chunks: VecDeque::new(),
                rx_chunks: VecDeque::new(),
                tx_limit: None,
                tx_bytes: 0,
                peer_eof: false,
                guest_shut_rd: false,
                guest_shut_wr: false,
                closed: false,
            }),
            wake: appine_hal::eventfd_nonblock().unwrap(),
            in_gen: AtomicU64::new(0),
            out_gen: AtomicU64::new(0),
        })
    }

    fn signal_wake(&self) {
        let _ = appine_hal::write(self.wake.as_raw_fd(), &1u64.to_ne_bytes());
    }

    fn push_from_host(&self, data: &[u8], fds: Vec<HostFd>) {
        let mut s = self.state.lock().unwrap();
        s.rx_chunks.push_back(HostMessage {
            data: data.to_vec(),
            fds,
        });
        self.in_gen.fetch_add(1, Ordering::AcqRel);
        drop(s);
        self.signal_wake();
    }

    fn set_peer_eof(&self) {
        let mut s = self.state.lock().unwrap();
        s.peer_eof = true;
        self.in_gen.fetch_add(1, Ordering::AcqRel);
        drop(s);
        self.signal_wake();
    }

    fn take_guest_chunk(&self) -> Option<(Vec<u8>, Vec<HostFd>)> {
        let mut s = self.state.lock().unwrap();
        let item = s.tx_chunks.pop_front()?;
        s.tx_bytes = s.tx_bytes.saturating_sub(item.0.len());
        self.out_gen.fetch_add(1, Ordering::AcqRel);
        drop(s);
        self.signal_wake();
        Some(item)
    }

    fn is_closed(&self) -> bool {
        self.state.lock().unwrap().closed
    }

    fn shutdown_flags(&self) -> (bool, bool) {
        let s = self.state.lock().unwrap();
        (s.guest_shut_rd, s.guest_shut_wr)
    }
}

impl DisplayConnection for MockDisplayConnection {
    fn send(&self, data: &[u8], fds: &mut Vec<HostFd>) -> Result<usize, Errno> {
        let mut s = self.state.lock().unwrap();
        if s.peer_eof || s.closed {
            return Err(Errno::EPIPE);
        }
        if let Some(limit) = s.tx_limit
            && s.tx_bytes >= limit
        {
            return Err(Errno::EAGAIN);
        }
        let take = match s.tx_limit {
            Some(limit) => data.len().min(limit - s.tx_bytes),
            None => data.len(),
        };
        let taken_fds = std::mem::take(fds);
        if take == 0 && taken_fds.is_empty() {
            return Ok(0);
        }
        s.tx_bytes += take;
        s.tx_chunks.push_back((data[..take].to_vec(), taken_fds));
        Ok(take)
    }

    fn recv(&self, max_bytes: usize, max_fds: usize) -> Result<HostMessage, Errno> {
        let mut s = self.state.lock().unwrap();
        let Some(front) = s.rx_chunks.front_mut() else {
            return if s.peer_eof {
                Ok(HostMessage::default())
            } else {
                Err(Errno::EAGAIN)
            };
        };
        let n = front.data.len().min(max_bytes);
        let data: Vec<u8> = front.data.drain(..n).collect();
        let fds_take = front.fds.len().min(max_fds);
        let fds: Vec<HostFd> = front.fds.drain(..fds_take).collect();
        if front.data.is_empty() && front.fds.is_empty() {
            s.rx_chunks.pop_front();
        }
        Ok(HostMessage { data, fds })
    }

    fn readiness(&self) -> i16 {
        let s = self.state.lock().unwrap();
        let mut ev = 0;
        if !s.rx_chunks.is_empty() {
            ev |= POLLIN | POLLRDNORM;
        }
        if s.peer_eof {
            ev |= POLLIN | POLLRDNORM | POLLRDHUP | POLLHUP;
        }
        let writable = s.tx_limit.is_none_or(|l| s.tx_bytes < l);
        if writable && !s.peer_eof {
            ev |= POLLOUT | POLLWRNORM;
        }
        ev
    }

    fn unread(&self) -> usize {
        self.state
            .lock()
            .unwrap()
            .rx_chunks
            .iter()
            .map(|m| m.data.len())
            .sum()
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

    fn shutdown_dir(&self, read: bool, write: bool) {
        let mut s = self.state.lock().unwrap();
        s.guest_shut_rd |= read;
        s.guest_shut_wr |= write;
    }

    fn close(&self) {
        let mut s = self.state.lock().unwrap();
        s.closed = true;
        drop(s);
        self.signal_wake();
    }
}

struct MockDisplayBackend {
    conns: Mutex<Vec<Arc<MockDisplayConnection>>>,
    shutdown_count: AtomicUsize,
    reject_accept: AtomicBool,
}

impl MockDisplayBackend {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            conns: Mutex::new(Vec::new()),
            shutdown_count: AtomicUsize::new(0),
            reject_accept: AtomicBool::new(false),
        })
    }

    fn last_conn(&self) -> Arc<MockDisplayConnection> {
        self.conns.lock().unwrap().last().unwrap().clone()
    }
}

impl DisplayBackend for MockDisplayBackend {
    fn accept(
        &self,
        peer_uid: u32,
        peer_gid: u32,
        peer_pid: i32,
    ) -> Result<Arc<dyn DisplayConnection>, Errno> {
        if self.reject_accept.load(Ordering::Acquire) {
            return Err(Errno::ECONNREFUSED);
        }
        let conn = MockDisplayConnection::new(peer_uid, peer_gid, peer_pid);
        self.conns.lock().unwrap().push(conn.clone());
        Ok(conn)
    }

    fn shutdown(&self) {
        self.shutdown_count.fetch_add(1, Ordering::SeqCst);
        for c in self.conns.lock().unwrap().iter() {
            c.set_peer_eof();
        }
    }
}

fn temp_store_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "appine-display-test-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let store = Store::create(&dir).unwrap();
    crate::vfs::dev::ensure_dev_nodes(&store).unwrap();
    dir
}

fn with_display_guest(
    uid: u32,
    backend: Option<Arc<MockDisplayBackend>>,
    run: impl FnOnce(&mut Cx<'_>, u64),
) {
    let dir = temp_store_dir("guest");
    let mut kernel = Kernel::new(Tier::Interpreter);
    let vfs = Rc::new(Vfs::open_with_devices(&dir, false, false, backend.is_some()).unwrap());
    let init = Rc::new(RefCell::new(ThreadGroup::new(
        INIT,
        0,
        Rc::new(RefCell::new(SigHandlers::default())),
    )));
    kernel.groups.insert(INIT, init.clone());
    if let Some(b) = backend {
        let ino = vfs.display_socket_ino().unwrap();
        let cred = Ucred::new(INIT, &init, 0, 0);
        let sock = Rc::new(RefCell::new(Socket::Unix(UnixSocket::host_listener(
            b.clone(),
            b"/run/appine/wayland-0",
            cred,
        ))));
        kernel.unix.insert(Name::Path(ino), &sock);
        kernel.display_listener = Some(sock);
        kernel.display = Some(b);
    }
    kernel.vfs = Some(vfs);
    let (proc, _buf, _cpu) =
        crate::pseudo::tests::add_task(&mut kernel, 20, uid, true, b"USER=test\0");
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

fn sockaddr_path(path: &[u8]) -> Vec<u8> {
    let mut a = (AF_UNIX as u16).to_le_bytes().to_vec();
    a.extend_from_slice(path);
    a.push(0);
    a
}

fn scm_rights_cmsg(fds: &[i32]) -> Vec<u8> {
    let mut control = Vec::new();
    let len = (CMSG_HDR + fds.len() * 4) as u64;
    control.extend_from_slice(&len.to_le_bytes());
    control.extend_from_slice(&SOL_SOCKET.to_le_bytes());
    control.extend_from_slice(&SCM_RIGHTS.to_le_bytes());
    for &fd in fds {
        control.extend_from_slice(&fd.to_le_bytes());
    }
    while control.len() % 8 != 0 {
        control.push(0);
    }
    control
}

fn write_mem(cx: &Cx<'_>, addr: u64, data: &[u8]) {
    cx.mm()
        .write(UserSlice::new(addr, data.len()), data)
        .unwrap();
}

fn write_cstr(cx: &mut Cx<'_>, addr: u64, s: &[u8]) {
    let mut buf = s.to_vec();
    buf.push(0);
    write_mem(cx, addr, &buf);
}

fn connect_wayland(cx: &mut Cx<'_>) -> (i32, super::SocketRef) {
    let sock = Rc::new(RefCell::new(unix::socket(SOCK_STREAM, 0).unwrap()));
    let addr = sockaddr_path(b"/run/appine/wayland-0");
    unix::connect(cx, &sock, true, &addr).unwrap();
    let fd = cx
        .install_fd(
            OpenFile::new(FileKind::Socket(sock.clone()), oflags::O_RDWR),
            false,
        )
        .unwrap();
    (fd, sock)
}

#[test]
fn socket_presence_permissions_and_uid1000_connect() {
    // When disabled, /run/appine/wayland-0 does not exist.
    with_display_guest(1000, None, |cx, io| {
        write_cstr(cx, io, b"/run/appine/wayland-0");
        assert_eq!(
            fs::newfstatat(cx, -100, io, io + 256, 0),
            Err(Errno::ENOENT)
        );
        let sock = Rc::new(RefCell::new(unix::socket(SOCK_STREAM, 0).unwrap()));
        assert_eq!(
            unix::connect(cx, &sock, true, &sockaddr_path(b"/run/appine/wayland-0")),
            Err(Errno::ENOENT)
        );
    });

    // When enabled, /run/appine/wayland-0 (S_IFSOCK | 0666) exists and UID 1000 connects cleanly,
    // observing peer credentials and /proc/net/unix listing.
    let backend = MockDisplayBackend::new();
    with_display_guest(1000, Some(backend.clone()), |cx, io| {
        write_cstr(cx, io, b"/run/appine/wayland-0");
        assert_eq!(fs::newfstatat(cx, -100, io, io + 256, 0), Ok(0));
        let mut st = [0u8; 128];
        cx.mm()
            .read(UserSlice::new(io + 256, 128), &mut st)
            .unwrap();
        let st_mode = u32::from_le_bytes(st[16..20].try_into().unwrap());
        assert_eq!(st_mode & mode::S_IFMT, mode::S_IFSOCK);
        assert_eq!(st_mode & 0o777, 0o666);

        let listing = crate::unix::proc_listing(
            &crate::pseudo::sockets(cx.kr())
                .into_iter()
                .map(|s| (s, 0))
                .collect::<Vec<_>>(),
        );
        assert!(
            listing.contains("00010000 0001 01") && listing.contains("/run/appine/wayland-0"),
            "unexpected /proc/net/unix:\n{listing}"
        );

        let listener = cx.kr().display_listener.as_ref().unwrap().clone();
        let acceptconn = match &*listener.borrow() {
            Socket::Unix(u) => {
                unix::getsockopt(u, SOL_SOCKET, SO_ACCEPTCONN, &cx.pid_ns(), &cx.cred()).unwrap()
            }
            _ => unreachable!(),
        };
        assert_eq!(i32::from_le_bytes(acceptconn.try_into().unwrap()), 1);

        let (fd, sock) = connect_wayland(cx);
        let conn = backend.last_conn();
        assert_eq!(
            (conn.peer_uid, conn.peer_gid, conn.peer_pid),
            (1000, 1000, 20)
        );

        let (pcred, pname) = match &*sock.borrow() {
            Socket::Unix(u) => (
                unix::getsockopt(u, SOL_SOCKET, SO_PEERCRED, &cx.pid_ns(), &cx.cred()).unwrap(),
                unix::sockname(u, true).unwrap(),
            ),
            _ => unreachable!(),
        };
        assert_eq!(i32::from_le_bytes(pcred[0..4].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(pcred[4..8].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(pcred[8..12].try_into().unwrap()), 0);
        assert_eq!(pname, sockaddr_path(b"/run/appine/wayland-0"));

        assert!(!conn.is_closed());
        drop(sock);
        cx.fds_mut().close(fd).unwrap();
        assert!(conn.is_closed());
    });
}

#[test]
fn scm_rights_memfd_both_directions_and_invalid_fd_rejection() {
    let backend = MockDisplayBackend::new();
    with_display_guest(1000, Some(backend.clone()), |cx, io| {
        let (_fd, sock) = connect_wayland(cx);
        let conn = backend.last_conn();

        // 1. Guest -> Host memfd zero-copy round-trip.
        write_cstr(cx, io, b"wl-shm-pool");
        let mfd = fs::memfd_create(cx, io, 0).unwrap() as i32;
        let payload = b"ARGB8888-PIXELS!";
        write_mem(cx, io + 64, payload);
        assert_eq!(
            fs::write(cx, mfd, io + 64, payload.len()),
            Ok(payload.len() as u64)
        );
        let cmsg = scm_rights_cmsg(&[mfd]);
        assert_eq!(
            unix::send(cx, &sock, true, b"shm-req", &[], &cmsg, 0),
            Ok(7)
        );
        let (sent_bytes, mut sent_fds) = conn.take_guest_chunk().unwrap();
        assert_eq!(sent_bytes, b"shm-req");
        assert_eq!(sent_fds.len(), 1);
        let HostFd::PinnedMemfd(host_memfd, guard) = sent_fds.pop().unwrap() else {
            panic!("expected HostFd::PinnedMemfd");
        };
        assert_eq!(guard.tracked_size(), 16);
        assert_eq!(guard.read_if_at_least(16, || 42u32), Some(42));
        let mut verify = [0u8; 16];
        assert_eq!(
            appine_hal::pread(host_memfd.as_raw_fd(), &mut verify, 0),
            Ok(16)
        );
        assert_eq!(&verify, payload);
        // Zero-copy check: guest overwrite is visible immediately through the host fd.
        let updated = b"UPDATED-SHM-DATA";
        write_mem(cx, io + 64, updated);
        assert_eq!(fs::lseek(cx, mfd, 0, 0), Ok(0));
        assert_eq!(
            fs::write(cx, mfd, io + 64, updated.len()),
            Ok(updated.len() as u64)
        );
        assert_eq!(
            appine_hal::pread(host_memfd.as_raw_fd(), &mut verify, 0),
            Ok(16)
        );
        assert_eq!(&verify, updated);
        // Shrink guard check: guest ftruncate updates tracked_size and blocks out-of-bounds reads.
        assert_eq!(fs::ftruncate(cx, mfd, 4), Ok(0));
        assert_eq!(guard.tracked_size(), 4);
        assert_eq!(guard.read_if_at_least(16, || 1u32), None);
        assert_eq!(guard.read_if_at_least(4, || 7u32), Some(7));
        assert_eq!(fs::ftruncate(cx, mfd, 32), Ok(0));
        assert_eq!(guard.tracked_size(), 32);
        assert_eq!(guard.read_if_at_least(32, || 9u32), Some(9));

        // 2. Reject unsupported fd kinds (read-only pipe end, O_PATH).
        let (r_end, _w_end) = PipeEnd::pair(PIPE_CAPACITY);
        let r_fd = cx
            .install_fd(
                OpenFile::new(FileKind::Pipe(r_end), oflags::O_RDONLY),
                false,
            )
            .unwrap();
        assert_eq!(
            unix::send(cx, &sock, true, b"bad", &[], &scm_rights_cmsg(&[r_fd]), 0),
            Err(Errno::EOPNOTSUPP)
        );
        let opath = OpenFile::new(FileKind::Path(crate::vfs::Node::ROOT), oflags::O_PATH);
        let opath_fd = cx.install_fd(opath, false).unwrap();
        assert_eq!(
            unix::send(
                cx,
                &sock,
                true,
                b"bad",
                &[],
                &scm_rights_cmsg(&[opath_fd]),
                0
            ),
            Err(Errno::EBADF)
        );

        // 3. Host -> Guest keymap memfd: fstat, read, mmap(PROT_READ, MAP_PRIVATE/MAP_SHARED),
        //    reject MAP_SHARED PROT_WRITE (EACCES) and epoll_ctl (EPERM).
        let host_km = appine_hal::memfd(c"xkb-keymap").unwrap();
        let keymap = b"xkb_keymap { xkb_keycodes \"evdev\" {}; };";
        assert_eq!(
            appine_hal::write(host_km.as_raw_fd(), keymap),
            Ok(keymap.len())
        );
        appine_hal::lseek(host_km.as_raw_fd(), 0, 0).unwrap();
        let km_owned: OwnedFd = host_km.into();
        conn.push_from_host(b"keymap", vec![HostFd::Memfd(km_owned)]);

        let msg = unix::recv(cx, &sock, true, 64, 64, 0).unwrap();
        assert_eq!(msg.data, b"keymap");
        assert_eq!(msg.control.len(), CMSG_HDR + 8);
        let guest_km_fd =
            i32::from_le_bytes(msg.control[CMSG_HDR..CMSG_HDR + 4].try_into().unwrap());
        msg.rights.unwrap().install(&mut cx.fds_mut(), true);
        assert_eq!(cx.fds().cloexec(guest_km_fd), Ok(true));

        assert_eq!(fs::fstat(cx, guest_km_fd, io + 256), Ok(0));
        let mut st = [0u8; 128];
        cx.mm()
            .read(UserSlice::new(io + 256, 128), &mut st)
            .unwrap();
        let st_mode = u32::from_le_bytes(st[16..20].try_into().unwrap());
        let st_size = i64::from_le_bytes(st[48..56].try_into().unwrap());
        assert_eq!(st_mode & mode::S_IFMT, mode::S_IFREG);
        assert_eq!(st_size as usize, keymap.len());

        for map_flag in [crate::mm::flags::MAP_PRIVATE, crate::mm::flags::MAP_SHARED] {
            let mapped = mem::mmap(
                cx,
                0,
                4096,
                appine_engine::prot::READ,
                map_flag,
                guest_km_fd,
                0,
            )
            .unwrap();
            let mut got = vec![0u8; keymap.len()];
            cx.mm()
                .read(UserSlice::new(mapped, keymap.len()), &mut got)
                .unwrap();
            assert_eq!(got, keymap);
        }
        assert_eq!(
            mem::mmap(
                cx,
                0,
                4096,
                appine_engine::prot::READ | appine_engine::prot::WRITE,
                crate::mm::flags::MAP_SHARED,
                guest_km_fd,
                0,
            ),
            Err(Errno::EACCES)
        );
        let ep = poll::epoll_create1(cx, 0).unwrap() as i32;
        write_mem(cx, io + 512, &[0u8; 16]);
        assert_eq!(
            poll::epoll_ctl(cx, ep, 1, guest_km_fd, io + 512),
            Err(Errno::EPERM)
        );
        assert_eq!(
            fs::read(cx, guest_km_fd, io + 1024, keymap.len()),
            Ok(keymap.len() as u64)
        );
        let mut got = vec![0u8; keymap.len()];
        cx.mm()
            .read(UserSlice::new(io + 1024, keymap.len()), &mut got)
            .unwrap();
        assert_eq!(got, keymap);
    });
}

#[test]
fn guest_pipe_external_source_drains_guest_first_streams_host_and_disables_fast_pipe() {
    let backend = MockDisplayBackend::new();
    with_display_guest(1000, Some(backend.clone()), |cx, io| {
        let (_fd, sock) = connect_wayland(cx);
        let conn = backend.last_conn();

        assert_eq!(fs::pipe2(cx, io, 0), Ok(0));
        let mut fds_raw = [0u8; 8];
        cx.mm().read(UserSlice::new(io, 8), &mut fds_raw).unwrap();
        let pr = i32::from_le_bytes(fds_raw[0..4].try_into().unwrap());
        let pw = i32::from_le_bytes(fds_raw[4..8].try_into().unwrap());

        // Add read end to epoll BEFORE sendmsg attaches the external source.
        let ep = poll::epoll_create1(cx, 0).unwrap() as i32;
        let mut ev = [0u8; 16];
        ev[0..4].copy_from_slice(&(0x001u32 | 0x8000_0000).to_le_bytes()); // EPOLLIN | EPOLLET
        ev[8..16].copy_from_slice(&42u64.to_le_bytes());
        write_mem(cx, io + 16, &ev);
        assert_eq!(poll::epoll_ctl(cx, ep, 1, pr, io + 16), Ok(0));

        // Write guest prefix before passing write end to host.
        write_mem(cx, io + 64, b"guest:");
        assert_eq!(fs::write(cx, pw, io + 64, 6), Ok(6));

        // Send write end via SCM_RIGHTS to host.
        assert_eq!(
            unix::send(cx, &sock, true, b"paste", &[], &scm_rights_cmsg(&[pw]), 0),
            Ok(5)
        );
        let (_, mut sent_fds) = conn.take_guest_chunk().unwrap();
        let HostFd::Pipe(host_write) = sent_fds.pop().unwrap() else {
            panic!("expected HostFd::Pipe");
        };

        let pipe_rc = match &cx.fds().get(pr).unwrap().borrow().kind {
            FileKind::Pipe(end) => end.pipe.clone(),
            _ => unreachable!(),
        };
        assert!(pipe_rc.borrow().has_external_sources());

        // Close guest write end: guest writers == 0, but host write end stays open so no EOF yet.
        cx.fds_mut().close(pw).unwrap();

        // Drain guest prefix first.
        assert_eq!(fs::read(cx, pr, io + 128, 32), Ok(6));
        let mut got = [0u8; 6];
        cx.mm().read(UserSlice::new(io + 128, 6), &mut got).unwrap();
        assert_eq!(&got, b"guest:");

        // Now empty while host has not written yet -> nonblocking read returns EAGAIN (not EOF).
        assert_eq!(
            fs::fcntl(cx, pr, 4 /* F_SETFL */, oflags::O_NONBLOCK as u64),
            Ok(0)
        );
        assert_eq!(fs::read(cx, pr, io + 128, 32), Err(Errno::EAGAIN));
        assert_eq!(
            poll::epoll_pwait(cx, ep, io + 256, 4, Some(Instant::now()), 0, 8),
            Ok(0)
        );

        // Host writes clipboard data -> epoll_pwait wakes (demoted from WakeObjects to Dynamic).
        assert_eq!(
            appine_hal::write(host_write.as_raw_fd(), b"host-clip"),
            Ok(9)
        );
        assert_eq!(
            poll::epoll_pwait(cx, ep, io + 256, 4, Some(Instant::now()), 0, 8),
            Ok(1)
        );
        // FIONREAD includes host-buffered bytes.
        assert_eq!(fs::ioctl(cx, pr, 0x541B, io + 320), Ok(0));
        let mut nbytes = [0u8; 4];
        cx.mm()
            .read(UserSlice::new(io + 320, 4), &mut nbytes)
            .unwrap();
        assert_eq!(i32::from_le_bytes(nbytes), 9);

        // Guest reads host bytes.
        assert_eq!(fs::read(cx, pr, io + 128, 32), Ok(9));
        let mut got2 = [0u8; 9];
        cx.mm()
            .read(UserSlice::new(io + 128, 9), &mut got2)
            .unwrap();
        assert_eq!(&got2, b"host-clip");

        // Host closes write end -> guest reads EOF (0) and external source is pruned.
        drop(host_write);
        assert_eq!(fs::read(cx, pr, io + 128, 32), Ok(0));
        assert!(!pipe_rc.borrow().has_external_sources());
    });
}

#[test]
fn host_pipe_to_guest_write_and_eof_and_host_stream_epoll_lt_et() {
    let backend = MockDisplayBackend::new();
    with_display_guest(1000, Some(backend.clone()), |cx, io| {
        let (sock_fd, sock) = connect_wayland(cx);
        let conn = backend.last_conn();

        // 1. Host -> Guest pipe write end (wl_data_source.send pattern).
        let (host_read, host_write) = appine_hal::pipe_nonblock().unwrap();
        conn.push_from_host(b"copy", vec![HostFd::Pipe(host_write)]);

        let msg = unix::recv(cx, &sock, true, 64, 64, 0).unwrap();
        assert_eq!(msg.data, b"copy");
        let guest_w = i32::from_le_bytes(msg.control[CMSG_HDR..CMSG_HDR + 4].try_into().unwrap());
        msg.rights.unwrap().install(&mut cx.fds_mut(), true);

        write_mem(cx, io, b"clipboard-from-guest");
        assert_eq!(fs::write(cx, guest_w, io, 20), Ok(20));
        cx.fds_mut().close(guest_w).unwrap();

        let mut host_buf = [0u8; 32];
        assert_eq!(
            appine_hal::read(host_read.as_raw_fd(), &mut host_buf),
            Ok(20)
        );
        assert_eq!(&host_buf[..20], b"clipboard-from-guest");
        // Closing guest fd closed the owned host write end -> host observes EOF (0).
        assert_eq!(
            appine_hal::read(host_read.as_raw_fd(), &mut host_buf),
            Ok(0)
        );

        // 2. HostStream epoll ET (second arrival while first is only partly read re-triggers).
        let ep = poll::epoll_create1(cx, 0).unwrap() as i32;
        let mut ev = [0u8; 16];
        ev[0..4].copy_from_slice(&(0x001u32 | 0x8000_0000).to_le_bytes()); // EPOLLIN | EPOLLET
        ev[8..16].copy_from_slice(&99u64.to_le_bytes());
        write_mem(cx, io + 16, &ev);
        assert_eq!(poll::epoll_ctl(cx, ep, 1, sock_fd, io + 16), Ok(0));

        assert_eq!(
            poll::epoll_pwait(cx, ep, io + 64, 4, Some(Instant::now()), 0, 8),
            Ok(0)
        );
        conn.push_from_host(b"abcdef", Vec::new());
        assert_eq!(
            poll::epoll_pwait(cx, ep, io + 64, 4, Some(Instant::now()), 0, 8),
            Ok(1)
        );
        assert_eq!(unix::recv(cx, &sock, true, 3, 0, 0).unwrap().data, b"abc");
        assert_eq!(
            poll::epoll_pwait(cx, ep, io + 64, 4, Some(Instant::now()), 0, 8),
            Ok(0)
        );
        conn.push_from_host(b"gh", Vec::new());
        assert_eq!(
            poll::epoll_pwait(cx, ep, io + 64, 4, Some(Instant::now()), 0, 8),
            Ok(1)
        );
        assert_eq!(unix::recv(cx, &sock, true, 16, 0, 0).unwrap().data, b"def");
        assert_eq!(unix::recv(cx, &sock, true, 16, 0, 0).unwrap().data, b"gh");

        // 3. shutdown(SHUT_WR) forwards to DisplayConnection::shutdown_dir.
        match &mut *sock.borrow_mut() {
            Socket::Unix(u) => unix::shutdown(u, 1).unwrap(),
            _ => unreachable!(),
        }
        assert_eq!(conn.shutdown_flags(), (false, true));
        assert_eq!(
            unix::send(
                cx,
                &sock,
                true,
                b"x",
                &[],
                &[],
                0x4000 /* MSG_NOSIGNAL */
            ),
            Err(Errno::EPIPE)
        );
    });
}

#[test]
fn machine_shutdown_invokes_display_backend_shutdown() {
    let dir = temp_store_dir("machine-shutdown");
    let backend = MockDisplayBackend::new();
    let opts = crate::MachineOptions {
        rootfs: Some(dir.clone()),
        ..crate::MachineOptions::default()
    };
    let machine =
        crate::Machine::start_with_devices(&opts, None, None, Some(backend.clone())).unwrap();
    machine.shutdown(crate::Power::PowerOff, Duration::from_secs(1));
    assert!(backend.shutdown_count.load(Ordering::SeqCst) >= 1);
    drop(machine);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn scm_rights_dma_buf_passes_as_the_same_buffer() {
    let backend = MockDisplayBackend::new();
    with_display_guest(1000, Some(backend.clone()), |cx, _io| {
        let (_fd, sock) = connect_wayland(cx);
        let conn = backend.last_conn();
        let buffer = super::gpu_tests::fake_buffer(8192);
        let file = super::gpu_tests::dma_buf_file(buffer, oflags::O_RDWR);
        let dmabuf = match &file.borrow().kind {
            FileKind::DmaBuf(d) => d.clone(),
            _ => unreachable!(),
        };
        let fd = cx.install_fd(file, true).unwrap();
        let cmsg = scm_rights_cmsg(&[fd]);
        assert_eq!(unix::send(cx, &sock, true, b"dmabuf", &[], &cmsg, 0), Ok(6));
        let (bytes, mut fds) = conn.take_guest_chunk().unwrap();
        assert_eq!(bytes, b"dmabuf");
        let Some(HostFd::DmaBuf(sent)) = fds.pop() else {
            panic!("expected HostFd::DmaBuf");
        };
        assert!(Arc::ptr_eq(&sent, &dmabuf));

        // Back to the guest: a read-only file of the same buffer.
        conn.push_from_host(b"back", vec![HostFd::DmaBuf(sent)]);
        let msg = unix::recv(cx, &sock, true, 64, 64, 0).unwrap();
        assert_eq!(msg.data, b"back");
        let guest = i32::from_le_bytes(msg.control[CMSG_HDR..CMSG_HDR + 4].try_into().unwrap());
        msg.rights.unwrap().install(&mut cx.fds_mut(), true);
        let file = cx.fds().get(guest).unwrap();
        let f = file.borrow();
        assert_eq!(f.flags & 3, oflags::O_RDONLY);
        assert!(matches!(&f.kind, FileKind::DmaBuf(d) if Arc::ptr_eq(d, &dmabuf)));
    });
}
