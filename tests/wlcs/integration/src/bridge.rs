//! Unix domain socketpair bridge between WLCS's `wl_display_connect_to_fd` client end
//! and `appine_wayland::Compositor`'s `DisplayBackend::accept` (`DisplayConnection`).

use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

use appine_kernel::display::{DisplayBackend, DisplayConnection, HostFd};
use appine_kernel::errno::Errno;
use appine_wayland::Compositor;

const MAX_RECV_BYTES: usize = 65_536;
const MAX_CMSG_FDS: usize = 32;

#[repr(align(8))]
struct CmsgBuffer([u8; 512]);

struct Pending<F> {
    data: Vec<u8>,
    offset: usize,
    fds: Vec<F>,
}

/// Opens a `SOCK_STREAM` Unix socketpair, attaches the server end to `compositor` via
/// `DisplayBackend::accept`, spawns a relay thread, and returns `(client_fd, join_handle)`.
///
/// The caller transfers ownership of `client_fd` to WLCS (`wl_display_connect_to_fd`).
pub(crate) fn spawn_client_bridge(
    compositor: &Compositor,
    stop_flag: Arc<AtomicBool>,
    stop_fd: RawFd,
) -> Result<(RawFd, JoinHandle<()>), i32> {
    let mut sv = [-1i32; 2];
    // SAFETY: `sv` is a valid 2-element output array for `socketpair`.
    if unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_CLOEXEC,
            0,
            sv.as_mut_ptr(),
        )
    } < 0
    {
        return Err(last_errno());
    }
    // SAFETY: `sv[0]` and `sv[1]` are newly created valid fds; RAII closes both on any error path.
    let client_fd = unsafe { OwnedFd::from_raw_fd(sv[0]) };
    let server_fd = unsafe { OwnedFd::from_raw_fd(sv[1]) };

    set_nonblock(server_fd.as_raw_fd())?;

    // SAFETY: `getuid`, `getgid`, and `getpid` are always safe to call.
    let (uid, gid, pid) = unsafe { (libc::getuid(), libc::getgid(), libc::getpid()) };
    let conn = compositor.accept(uid, gid, pid).map_err(|err| err.0)?;

    let thread_conn = Arc::clone(&conn);
    let handle = thread::Builder::new()
        .name("wlcs-bridge".to_owned())
        .spawn(move || run_bridge(server_fd, thread_conn, stop_flag, stop_fd))
        .map_err(|_| {
            conn.close();
            libc::ENOMEM
        })?;

    Ok((client_fd.into_raw_fd(), handle))
}

fn run_bridge(
    server_fd: OwnedFd,
    conn: Arc<dyn DisplayConnection>,
    stop_flag: Arc<AtomicBool>,
    stop_fd: RawFd,
) {
    let raw_sock = server_fd.as_raw_fd();
    let wake_fd = conn.wake_raw_fd();

    let mut pending_c2s: Option<Pending<HostFd>> = None;
    let mut pending_s2c: Option<Pending<OwnedFd>> = None;
    let mut c2s_closed = false;
    let mut server_eof = false;

    loop {
        if stop_flag.load(Ordering::Acquire) {
            break;
        }

        // Drain wake eventfd before inspecting queues so concurrent readiness changes re-signal it.
        let _ = conn.drain_wake();

        // 1. Drain client -> server bytes/fds into DisplayConnection.
        while !c2s_closed {
            if pending_c2s.is_none() {
                match recv_from_socket(raw_sock) {
                    Ok(Some(chunk)) if chunk.data.is_empty() && chunk.fds.is_empty() => {
                        conn.close();
                        return;
                    }
                    Ok(Some(chunk)) => pending_c2s = Some(chunk),
                    Ok(None) => break,
                    Err(_) => {
                        conn.close();
                        return;
                    }
                }
            }
            let mut p = pending_c2s.take().unwrap();
            match conn.send(&p.data[p.offset..], &mut p.fds) {
                Ok(n) => {
                    p.offset += n;
                    if p.offset < p.data.len() || !p.fds.is_empty() {
                        pending_c2s = Some(p);
                        break;
                    }
                }
                Err(Errno::EAGAIN) => {
                    pending_c2s = Some(p);
                    break;
                }
                Err(_) => {
                    // Keep draining server -> client so any queued wl_display.error reaches client.
                    c2s_closed = true;
                }
            }
        }

        // 2. Drain server -> client bytes/fds to the Unix socket.
        while !server_eof || pending_s2c.is_some() {
            if pending_s2c.is_none() {
                match conn.recv(MAX_RECV_BYTES, MAX_CMSG_FDS) {
                    Ok(msg) if msg.data.is_empty() && msg.fds.is_empty() => {
                        server_eof = true;
                        break;
                    }
                    Ok(msg) => {
                        pending_s2c = Some(Pending {
                            data: msg.data,
                            offset: 0,
                            fds: msg.fds.into_iter().map(unwrap_host_fd).collect(),
                        });
                    }
                    Err(Errno::EAGAIN) => break,
                    Err(_) => {
                        server_eof = true;
                        break;
                    }
                }
            }
            let mut p = pending_s2c.take().unwrap();
            match send_to_socket(raw_sock, &p.data[p.offset..], &p.fds) {
                Ok(n) if n > 0 => {
                    // Ancillary fds are delivered with the first byte written by sendmsg.
                    p.fds.clear();
                    p.offset += n;
                    if p.offset < p.data.len() {
                        pending_s2c = Some(p);
                        break;
                    }
                }
                Ok(_) => {
                    pending_s2c = Some(p);
                    break;
                }
                Err(e) if e == libc::EAGAIN || e == libc::EWOULDBLOCK => {
                    pending_s2c = Some(p);
                    break;
                }
                Err(_) => {
                    conn.close();
                    return;
                }
            }
        }

        if server_eof && pending_s2c.is_none() {
            // All server events flushed; dropping `server_fd` signals clean EOF to client.
            return;
        }
        if conn.drain_wake() {
            continue;
        }

        let mut sock_events = 0i16;
        if !c2s_closed && pending_c2s.is_none() {
            sock_events |= libc::POLLIN;
        }
        if pending_s2c.is_some() {
            sock_events |= libc::POLLOUT;
        }

        let mut pfds = [
            libc::pollfd {
                fd: raw_sock,
                events: sock_events,
                revents: 0,
            },
            libc::pollfd {
                fd: stop_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_fd.unwrap_or(-1),
                events: if wake_fd.is_some() { libc::POLLIN } else { 0 },
                revents: 0,
            },
        ];
        let nfds = if wake_fd.is_some() { 3 } else { 2 };

        // SAFETY: `pfds` has `nfds` valid entries.
        if unsafe { libc::poll(pfds.as_mut_ptr(), nfds, 50) } < 0 {
            if last_errno() == libc::EINTR {
                continue;
            }
            conn.close();
            return;
        }
        if pfds[1].revents & libc::POLLIN != 0 {
            break;
        }
    }

    conn.close();
}

fn recv_from_socket(fd: RawFd) -> Result<Option<Pending<HostFd>>, i32> {
    let mut data = vec![0u8; MAX_RECV_BYTES];
    let mut iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    let mut cmsg_buf = CmsgBuffer([0u8; 512]);
    // SAFETY: `msghdr` is a plain C struct initialized with valid stack buffer pointers.
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.0.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_buf.0.len();

    let n = loop {
        // SAFETY: `msg` references valid buffers for the duration of `recvmsg`.
        let rc = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if rc >= 0 {
            break rc as usize;
        }
        let err = last_errno();
        if err == libc::EINTR {
            continue;
        }
        if err == libc::EAGAIN || err == libc::EWOULDBLOCK {
            return Ok(None);
        }
        return Err(err);
    };

    data.truncate(n);
    let mut fds = Vec::new();
    // SAFETY: Walking kernel-written control messages inside `cmsg_buf`.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let header_len = libc::CMSG_LEN(0) as usize;
                let count = (*cmsg).cmsg_len.saturating_sub(header_len) / size_of::<RawFd>();
                let data_ptr = libc::CMSG_DATA(cmsg);
                for i in 0..count {
                    let raw_fd =
                        ptr::read_unaligned(data_ptr.add(i * size_of::<RawFd>()).cast::<RawFd>());
                    if raw_fd >= 0 {
                        fds.push(classify_received_fd(OwnedFd::from_raw_fd(raw_fd)));
                    }
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }

    Ok(Some(Pending {
        data,
        offset: 0,
        fds,
    }))
}

fn send_to_socket(fd: RawFd, data: &[u8], fds: &[OwnedFd]) -> Result<usize, i32> {
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    let mut cmsg_buf = CmsgBuffer([0u8; 512]);
    // SAFETY: `msghdr` is a plain C struct initialized with valid stack buffer pointers.
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;

    if !fds.is_empty() {
        let fds_bytes = fds.len() * size_of::<RawFd>();
        // SAFETY: `CMSG_SPACE` / `CMSG_LEN` compute kernel-aligned ancillary lengths.
        let space = unsafe { libc::CMSG_SPACE(fds_bytes as u32) as usize };
        assert!(
            space <= cmsg_buf.0.len(),
            "too many SCM_RIGHTS fds in one message"
        );
        msg.msg_control = cmsg_buf.0.as_mut_ptr().cast();
        msg.msg_controllen = space;

        // SAFETY: `cmsg_buf` is zero-initialized, 8-byte aligned, and large enough for `space`.
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(fds_bytes as u32) as usize;
            let data_ptr = libc::CMSG_DATA(cmsg);
            for (i, owned) in fds.iter().enumerate() {
                ptr::write_unaligned(
                    data_ptr.add(i * size_of::<RawFd>()).cast::<RawFd>(),
                    owned.as_raw_fd(),
                );
            }
        }
    }

    loop {
        // SAFETY: `msg` references valid buffers for the duration of `sendmsg`.
        let rc = unsafe { libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL) };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let err = last_errno();
        if err != libc::EINTR {
            return Err(err);
        }
    }
}

fn classify_received_fd(fd: OwnedFd) -> HostFd {
    // SAFETY: `st` is initialized by `fstat` on a valid open descriptor.
    let mut st: libc::stat = unsafe { zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } == 0
        && (st.st_mode & libc::S_IFMT) == libc::S_IFIFO
    {
        HostFd::Pipe(fd)
    } else {
        HostFd::Memfd(fd)
    }
}

fn unwrap_host_fd(fd: HostFd) -> OwnedFd {
    match fd {
        HostFd::Memfd(owned) | HostFd::PinnedMemfd(owned, _) | HostFd::Pipe(owned) => owned,
        HostFd::DmaBuf(_) => unreachable!("the compositor sends no dma-bufs"),
    }
}

fn set_nonblock(fd: RawFd) -> Result<(), i32> {
    // SAFETY: Standard `fcntl(F_GETFL/F_SETFL)` on a valid descriptor.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(last_errno());
        }
    }
    Ok(())
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}
