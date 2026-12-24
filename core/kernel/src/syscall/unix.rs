//! AF_UNIX socket syscalls (the data structures are in [`crate::unix`]).
//!
//! [`super::net`] passes calls here when it finds the socket is AF_UNIX. Blocking operations use
//! [`Cx::wait_objects`] to wait for other threads to change a channel's state (they all request a
//! wake of that channel, see [`UnixSocket::wake_objects`]); they can be interrupted by signals and
//! time out according to `SO_RCVTIMEO`/`SO_SNDTIMEO`.

use std::os::fd::{AsRawFd, OwnedFd};
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::time::{Duration, Instant};

use super::fs::{AT_FDCWD, create_parent_at, lookup_at};
use super::net::{Message, SocketRef, epipe, timeval};
use crate::cell::RefCell;
use crate::cred::cap;
use crate::display::{DisplayConnection, HostFd};
use crate::errno::Errno;
use crate::fd::{FileKind, FileRef, OpenFile, oflags};
use crate::kernel::{Cx, Kernel, request_wake_object, wake};
use crate::net::{AF_UNIX, SO_PASSPIDFD, SO_PEERPIDFD, SOCK_DGRAM, SOCK_RAW, SOCK_STREAM, Socket};
use crate::pipe::Pipe;
use crate::unix::{
    ChannelRef, Link, Name, Packet, Pass, Received, SO_TIMESTAMP_NEW, SO_TIMESTAMP_OLD,
    SO_TIMESTAMPNS_NEW, SO_TIMESTAMPNS_OLD, SOCK_SEQPACKET, SOCKADDR_UN_LEN, SenderState,
    SendingRights, Tstamp, Ucred, UnixSocket, dgram_max_len, stream_chunk_limit, unnamed,
};
use crate::vfs::Node;
use crate::vfs::store::mode;

const SOL_SOCKET: i32 = 1;
const SO_TYPE: i32 = 3;
const SO_ERROR: i32 = 4;
const SO_SNDBUF: i32 = 7;
const SO_PASSCRED: i32 = 16;
const SO_PEERCRED: i32 = 17;
const SO_SNDLOWAT: i32 = 19;
const SO_RCVTIMEO: i32 = 20;
const SO_SNDTIMEO: i32 = 21;
const SO_ACCEPTCONN: i32 = 30;
const SO_SNDBUFFORCE: i32 = 32;
const SO_PROTOCOL: i32 = 38;
const SO_DOMAIN: i32 = 39;

const SCM_RIGHTS: i32 = 1;
const SCM_CREDENTIALS: i32 = 2;
const SCM_PIDFD: i32 = 4;
/// The most open files one message passes (Linux's `SCM_MAX_FD`).
const SCM_MAX_FD: usize = 253;

const MSG_PEEK: u32 = 0x2;
const MSG_CTRUNC: u32 = 0x8;
const MSG_TRUNC: u32 = 0x20;
const MSG_DONTWAIT: u32 = 0x40;
const MSG_WAITALL: u32 = 0x100;

/// The length of a `cmsghdr` (64-bit).
const CMSG_HDR: usize = 16;
/// The upper limit of the listen backlog (`SOMAXCONN`).
const SOMAXCONN: usize = 4096;

const CLOCK_REALTIME: i32 = 0;

const POLLIN: i16 = 0x001;
const POLLOUT: i16 = 0x004;
const POLLERR: i16 = 0x008;
const POLLHUP: i16 = 0x010;
const POLLRDHUP: i16 = 0x2000;

// ---- Creating sockets ----

/// Creates an AF_UNIX socket.
pub(super) fn socket(ty: i32, protocol: i32) -> Result<Socket, Errno> {
    Ok(Socket::Unix(UnixSocket::new(socket_type(ty, protocol)?)))
}

/// socketpair(2): two sockets connected to each other.
pub(super) fn pair(cx: &Cx<'_>, ty: i32, protocol: i32) -> Result<(Socket, Socket), Errno> {
    let (mut a, mut b) = UnixSocket::pair(socket_type(ty, protocol)?, cx.ucred());
    let qlen = max_dgram_qlen(cx);
    let cred = cx.cred();
    for s in [&mut a, &mut b] {
        s.set_max_qlen(qlen);
        s.uid = cred.fsuid;
        s.gid = cred.fsgid;
    }
    let net = cx.task.ns.borrow().net.clone();
    if net.host_net.is_some() {
        a.net = Some(net.clone());
        b.net = Some(net);
    }
    Ok((Socket::Unix(a), Socket::Unix(b)))
}

/// `net.unix.max_dgram_qlen` of the caller's network namespace, which a datagram socket takes when
/// created (Linux's `unix_create1`).
pub(super) fn max_dgram_qlen(cx: &Cx<'_>) -> i64 {
    let net = cx.task.ns.borrow().net.clone();
    let conf = &net.devs.borrow().conf;
    crate::netconf::sysctl_read(conf, "unix/max_dgram_qlen")
        .trim()
        .parse()
        .unwrap_or(crate::unix::MAX_DGRAM_QLEN as i64)
}

/// Checks the socket type and protocol and returns the actual type.
fn socket_type(ty: i32, protocol: i32) -> Result<i32, Errno> {
    if protocol != 0 && protocol != AF_UNIX {
        return Err(Errno::EPROTONOSUPPORT);
    }
    match ty {
        SOCK_STREAM | SOCK_DGRAM | SOCK_SEQPACKET => Ok(ty),
        // As on Linux, SOCK_RAW is treated as datagram
        SOCK_RAW => Ok(SOCK_DGRAM),
        _ => Err(Errno::ESOCKTNOSUPPORT),
    }
}

// ---- Names and connections ----

pub(super) fn bind(cx: &mut Cx<'_>, sock: &SocketRef, addr: &[u8]) -> Result<(), Errno> {
    if with(sock, |u| !u.addr.borrow().is_empty()) {
        return Err(Errno::EINVAL);
    }
    bind_addr(cx, sock, parse(addr)?)
}

fn bind_addr(cx: &mut Cx<'_>, sock: &SocketRef, addr: Addr<'_>) -> Result<(), Errno> {
    let mut bound = unnamed();
    let (net, ty) = with(sock, |u| (u.net_id(), u.ty));
    match addr {
        Addr::Unnamed => {
            let path = cx.k().unix.autobind(net, ty, sock).ok_or(Errno::ENOSPC)?;
            bound.extend_from_slice(&path);
        }
        Addr::Abstract(p) => {
            if !cx
                .k()
                .unix
                .insert(Name::Abstract(net, ty, p.to_vec()), sock)
            {
                return Err(Errno::EADDRINUSE);
            }
            bound.extend_from_slice(p);
        }
        Addr::Path(p) => {
            // As on Linux, create a socket node in the file system; fail when it already
            // exists. When the path is / or ends with ., it refers to an existing directory
            let key = if let Some(key) = super::fuse::bind_socket(cx, p, sock)? {
                key
            } else {
                let in_use = |e: Errno| {
                    if e == Errno::EEXIST {
                        Errno::EADDRINUSE
                    } else {
                        e
                    }
                };
                let (mnt, dir, name, ovl) = create_parent_at(cx, AT_FDCWD, p).map_err(in_use)?;
                if name == b"." || name == b".." {
                    return Err(Errno::EADDRINUSE);
                }
                let vfs = cx.vfs()?;
                super::fs::reject_trailing_slash(&vfs, (mnt, dir), name, p).map_err(in_use)?;
                let cred = cx.cred();
                let dir_st =
                    super::fs::may_create(&vfs, &cred, (mnt, dir), name).map_err(in_use)?;
                let (uid, gid, perm) = cred.new_owner(&dir_st, 0o777, cx.umask(), false);
                let tmpfs = super::fs::tmpfs_reserve(&vfs, (mnt, dir), 0)?;
                let ino = super::fs::create_in(
                    &vfs,
                    (mnt, dir),
                    name,
                    dir_st.default_acl.as_deref(),
                    || {
                        vfs.store()
                            .mknod(dir, name, mode::S_IFSOCK | perm, 0, uid, gid)
                    },
                    |&ino| ino,
                )
                .map_err(in_use)?;
                super::fs::tmpfs_created(&vfs, tmpfs, 0);
                super::fs::created_events(cx.kr(), (dir, ovl), name, 0);
                ino
            };
            cx.k().unix.insert(Name::Path(key), sock);
            bound.extend_from_slice(p);
            bound.push(0);
        }
    }
    with(sock, |u| *u.addr.borrow_mut() = bound);
    Ok(())
}

/// Linux assigns a reply address before looking up the peer, even if that lookup fails.
fn autobind_if_needed(cx: &mut Cx<'_>, sock: &SocketRef, peer: Option<&[u8]>) -> Result<(), Errno> {
    let needs_name = with(sock, |u| {
        u.addr.borrow().is_empty() && u.receive_queue().borrow().pass.wants_stamp()
    });
    if !needs_name {
        return Ok(());
    }
    if let Some(peer) = peer
        && matches!(parse(peer)?, Addr::Unnamed)
    {
        return Err(Errno::EINVAL);
    }
    bind_addr(cx, sock, Addr::Unnamed)
}

pub(super) fn listen(u: &mut UnixSocket, backlog: i32, cred: Ucred) -> Result<(), Errno> {
    let backlog = usize::try_from(backlog).map_or(SOMAXCONN, |b| b.min(SOMAXCONN));
    if u.ty == SOCK_DGRAM {
        return Err(Errno::EOPNOTSUPP);
    }
    if u.addr.borrow().is_empty() {
        return Err(Errno::EINVAL);
    }
    match &mut u.link {
        Link::None => {
            u.link = Link::Listening {
                backlog,
                pending: Default::default(),
                cred,
            };
            Ok(())
        }
        // unix_listen: every listen records the credentials again, and a larger backlog wakes the
        // connectors waiting for room
        Link::Listening {
            backlog: b,
            cred: c,
            ..
        } => {
            if backlog > *b {
                request_wake_object(wake::of(&u.rx));
            }
            *b = backlog;
            *c = cred;
            Ok(())
        }
        _ => Err(Errno::EINVAL),
    }
}

pub(super) fn accept(
    cx: &mut Cx<'_>,
    sock: &SocketRef,
    nonblock: bool,
) -> Result<(SocketRef, Vec<u8>), Errno> {
    let (timeout, queue) = with(sock, |u| (u.rcvtimeo, u.rx.clone()));
    let deadline = deadline(timeout);
    loop {
        let new = with(sock, |u| match &mut u.link {
            Link::Listening { pending, .. } => Ok(pending.pop_front()),
            _ => Err(Errno::EINVAL),
        })?;
        if let Some(new) = new {
            let pass = with(sock, |u| u.receive_queue().borrow().pass);
            let cred = cx.cred();
            with(&new, |u| {
                u.embryo = false;
                u.uid = cred.fsuid;
                u.gid = cred.fsgid;
                u.receive_queue().borrow_mut().pass = pass;
            });
            cx.k().unix.remove_embryo(&new);
            // Connects waiting for room in the backlog can go on now
            request_wake_object(wake::of(&queue));
            let peer = with(&new, |u| u.peer_name()).unwrap_or_else(unnamed);
            return Ok((new, peer));
        }
        block(cx, nonblock, deadline, &queue)?;
    }
}

pub(super) fn connect(
    cx: &mut Cx<'_>,
    sock: &SocketRef,
    nonblock: bool,
    addr: &[u8],
) -> Result<(), Errno> {
    let (ty, timeout) = with(sock, |u| (u.ty, u.sndtimeo));
    if ty == SOCK_DGRAM && addr.starts_with(&[0, 0]) {
        // AF_UNSPEC disconnects without choosing a local name.
        relink_dgram(cx, sock, Link::None);
        return Ok(());
    }
    autobind_if_needed(cx, sock, Some(addr))?;
    if ty == SOCK_DGRAM {
        return connect_dgram(cx, sock, addr);
    }
    let cred = cx.ucred();
    let deadline = deadline(timeout);
    loop {
        with(sock, |u| match u.link {
            Link::None => Ok(()),
            Link::Listening { .. } | Link::HostListening { .. } => Err(Errno::EINVAL),
            _ => Err(Errno::EISCONN),
        })?;
        let target = find(cx, sock, addr)?;
        if Rc::ptr_eq(&target, sock) {
            return Err(Errno::ECONNREFUSED);
        }
        let host_accept = {
            let t = target.borrow();
            match &*t {
                Socket::Unix(server) if server.ty != ty => return Err(Errno::EPROTOTYPE),
                Socket::Unix(server) => match &server.link {
                    Link::HostListening {
                        backend,
                        cred: server_cred,
                    } => Some((backend.clone(), server.addr.clone(), server_cred.clone())),
                    _ => None,
                },
                _ => return Err(Errno::ECONNREFUSED),
            }
        };
        if let Some((backend, server_addr, server_cred)) = host_accept {
            let conn = backend.accept(cred.uid, cred.gid, cred.pid.tgid)?;
            let own = with(sock, |u| {
                u.connect_host_stream(&server_addr, server_cred, conn);
                wake::of(&u.rx)
            });
            request_wake_object(own);
            return Ok(());
        }
        let queue = {
            let mut t = target.borrow_mut();
            let Socket::Unix(server) = &mut *t else {
                return Err(Errno::ECONNREFUSED);
            };
            if server.ty != ty {
                return Err(Errno::EPROTOTYPE);
            }
            let Link::Listening {
                backlog,
                pending,
                cred: server_cred,
            } = &mut server.link
            else {
                return Err(Errno::ECONNREFUSED);
            };
            // As on Linux, at most backlog + 1 connections wait for accept
            if pending.len() <= *backlog {
                let (end, own) = with(sock, |u| {
                    (
                        u.connect_stream(&server.addr, server_cred.clone(), cred.clone()),
                        wake::of(&u.rx),
                    )
                });
                let embryo = Rc::new(RefCell::new(Socket::Unix(end)));
                pending.push_back(embryo.clone());
                server.connections += 1;
                request_wake_object(wake::of(&server.rx));
                // Connected: threads polling this socket registered its own receive queue
                request_wake_object(own);
                drop(t);
                cx.k().unix.add_embryo(&embryo);
                return Ok(());
            }
            server.rx.clone()
        };
        block(cx, nonblock, deadline, &queue)?;
    }
}

fn connect_dgram(cx: &mut Cx<'_>, sock: &SocketRef, addr: &[u8]) -> Result<(), Errno> {
    let target = find(cx, sock, addr)?;
    let own_rx = with(sock, |u| Rc::downgrade(&u.rx));
    let link = match &*target.borrow() {
        // unix_may_send: a peer connected to another socket takes nothing from this one
        Socket::Unix(p) if p.ty == SOCK_DGRAM => match &p.link {
            Link::Dgram { tx, .. } if !Weak::ptr_eq(tx, &own_rx) => return Err(Errno::EPERM),
            _ => Link::Dgram {
                tx: Rc::downgrade(&p.rx),
                peer_addr: p.addr.clone(),
            },
        },
        Socket::Unix(_) => return Err(Errno::EPROTOTYPE),
        _ => return Err(Errno::ECONNREFUSED),
    };
    relink_dgram(cx, sock, link);
    Ok(())
}

/// Replaces a datagram socket's link and releases any purged `SCM_RIGHTS` files after borrows end.
fn relink_dgram(cx: &mut Cx<'_>, sock: &SocketRef, link: Link) {
    let dropped = with(sock, |u| u.set_dgram_link(link));
    if !dropped.is_empty() {
        crate::unix::released(cx.k(), dropped);
    }
}

// ---- Sending and receiving ----

pub(super) fn send(
    cx: &mut Cx<'_>,
    sock: &SocketRef,
    nonblock: bool,
    data: &[u8],
    addr: &[u8],
    control: &[u8],
    flags: u32,
) -> Result<usize, Errno> {
    let nonblock = nonblock || flags & MSG_DONTWAIT != 0;
    let (files, declared) = rights(cx, control)?;
    let mut files = SendingRights::track(cx.k(), files);
    let (ty, timeout) = with(sock, |u| (u.ty, u.sndtimeo));
    let deadline = deadline(timeout);
    if ty == SOCK_DGRAM {
        return send_dgram(cx, sock, nonblock, deadline, data, addr, files, declared);
    }
    if ty == SOCK_SEQPACKET && with(sock, |u| matches!(u.link, Link::Stream { .. })) {
        autobind_if_needed(cx, sock, None)?;
    }
    // A stream socket takes no destination (unix_stream_sendmsg); seqpacket ignores it
    if ty == SOCK_STREAM && !addr.is_empty() {
        let connected = with(sock, |u| {
            matches!(u.link, Link::Stream { .. } | Link::HostStream { .. })
        });
        return Err(if connected {
            Errno::EISCONN
        } else {
            Errno::EOPNOTSUPP
        });
    }
    if let Some(conn) = with(sock, |u| u.host_stream().cloned()) {
        let files = files.map(|r| r.into_files()).unwrap_or_default();
        return send_host_stream(cx, sock, conn, nonblock, deadline, data, files, flags);
    }
    let outq = with(sock, |u| u.outq.clone());
    let mut done = 0;
    loop {
        let (tx, stamp) = with(sock, |u| match &u.link {
            Link::Stream { rx, tx, .. } => Ok((tx.clone(), rx.borrow().pass.wants_stamp())),
            _ => Err(Errno::ENOTCONN),
        })?;
        let sndbuf = outq.sndbuf();
        {
            let mut c = tx.borrow_mut();
            if c.eof || c.closed {
                drop(c);
                return if done > 0 {
                    Ok(done)
                } else if ty == SOCK_SEQPACKET {
                    // Linux's unix_seqpacket_sendmsg delegates to unix_dgram_sendmsg, which
                    // returns EPIPE without raising SIGPIPE.
                    Err(Errno::EPIPE)
                } else {
                    Err(epipe(cx, flags))
                };
            }
            if ty == SOCK_SEQPACKET {
                if data.len() > dgram_max_len(sndbuf) {
                    return Err(Errno::EMSGSIZE);
                }
                if outq.has_room() {
                    let cred = packet_cred(cx, declared.as_ref(), stamp || c.pass.wants_stamp());
                    let mut p = packet(cx.k(), &tx, data, files, cred, &outq);
                    p.time = c.tstamp.on.then(realtime);
                    c.push(p);
                    return Ok(data.len());
                }
            } else {
                if data.is_empty() && files.is_none() {
                    return Ok(0);
                }
                // Linux's unix_stream_sendmsg checks sk_wmem_alloc < sk_sndbuf before allocating
                // each chunk of up to min((sk_sndbuf >> 1) - 64, STREAM_MAX_CHUNK) bytes, charging
                // its skb truesize to the sender. Open files go with the first chunk; zero-byte
                // sends carrying SCM_RIGHTS still wait when the send buffer is full.
                if outq.has_room() {
                    let n = (data.len() - done).min(stream_chunk_limit(sndbuf));
                    let cred = packet_cred(cx, declared.as_ref(), stamp || c.pass.wants_stamp());
                    c.push(packet(
                        cx.k(),
                        &tx,
                        &data[done..done + n],
                        files.take(),
                        cred,
                        &outq,
                    ));
                    done += n;
                    if done == data.len() {
                        return Ok(done);
                    }
                    continue;
                }
            }
        }
        if let Err(e) = block_on(cx, nonblock, deadline, &[wake::of(&tx), outq.wake_object()]) {
            return if done > 0 { Ok(done) } else { Err(e) };
        }
    }
}

/// Parses sendmsg's control messages, taking out the open files `SCM_RIGHTS` passes and the
/// credentials `SCM_CREDENTIALS` declares (kernel IDs, global pid). Non-`SOL_SOCKET` control
/// messages are skipped after length validation (Linux's `__scm_send`).
fn rights(cx: &Cx<'_>, control: &[u8]) -> Result<(Vec<FileRef>, Option<Ucred>), Errno> {
    let mut files = Vec::new();
    let mut declared = None;
    let mut off = 0;
    while off + CMSG_HDR <= control.len() {
        let h = &control[off..];
        let len = u64::from_le_bytes(h[..8].try_into().unwrap()) as usize;
        let level = i32::from_le_bytes(h[8..12].try_into().unwrap());
        let ty = i32::from_le_bytes(h[12..16].try_into().unwrap());
        if len < CMSG_HDR || len > h.len() {
            return Err(Errno::EINVAL);
        }
        if level != SOL_SOCKET {
            off += len.next_multiple_of(8);
            continue;
        }
        match ty {
            SCM_RIGHTS => {
                let n = (len - CMSG_HDR) / 4;
                if files.len() + n > SCM_MAX_FD {
                    return Err(Errno::EINVAL);
                }
                for fd in h[CMSG_HDR..CMSG_HDR + n * 4].chunks_exact(4) {
                    files.push(cx.fds().get(i32::from_le_bytes(fd.try_into().unwrap()))?);
                }
            }
            SCM_CREDENTIALS => {
                if len != CMSG_HDR + 12 {
                    return Err(Errno::EINVAL);
                }
                let word = |i: usize| {
                    u32::from_le_bytes(
                        h[CMSG_HDR + i * 4..CMSG_HDR + i * 4 + 4]
                            .try_into()
                            .unwrap(),
                    )
                };
                declared = Some(check_creds(cx, word(0) as i32, word(1), word(2))?);
            }
            _ => return Err(Errno::EINVAL),
        }
        off += len.next_multiple_of(8);
    }
    Ok((files, declared))
}

/// The credentials the sender declares in `SCM_CREDENTIALS` (Linux's `scm_check_creds` and
/// `__scm_send`): the IDs must have a mapping in the sender's own namespace (EINVAL); the pid must
/// be the sender's own, or the sender must have CAP_SYS_ADMIN over the owner of its pid namespace;
/// the user ID must be one of its real, effective and saved ones, or it must have CAP_SETUID, and
/// likewise for the group ID (CAP_SETGID), otherwise EPERM; a pid that does not exist is ESRCH.
fn check_creds(cx: &Cx<'_>, pid: i32, uid: u32, gid: u32) -> Result<Ucred, Errno> {
    let c = cx.cred();
    let (Some(kuid), Some(kgid)) = (c.uid_in(uid), c.gid_in(gid)) else {
        return Err(Errno::EINVAL);
    };
    let pid_ok = pid == cx.pid_out(cx.tgid()) || c.ns_capable(&cx.pid_ns().owner, cap::SYS_ADMIN);
    let uid_ok = [c.ruid, c.euid, c.suid].contains(&kuid) || c.capable_here(cap::SETUID);
    let gid_ok = [c.rgid, c.egid, c.sgid].contains(&kgid) || c.capable_here(cap::SETGID);
    if !(pid_ok && uid_ok && gid_ok) {
        return Err(Errno::EPERM);
    }
    let global = cx.pid_in(pid);
    if pid <= 0 {
        return Err(Errno::ESRCH);
    }
    let leader = cx.kr().tasks.get(&global).map_or(global, |task| task.tgid);
    let group = cx.kr().groups.get(&leader).ok_or(Errno::ESRCH)?;
    Ok(Ucred::new(global, group, kuid, kgid))
}

#[allow(clippy::too_many_arguments)]
fn send_dgram(
    cx: &mut Cx<'_>,
    sock: &SocketRef,
    nonblock: bool,
    deadline: Option<Instant>,
    data: &[u8],
    addr: &[u8],
    files: Option<Rc<SendingRights>>,
    declared: Option<Ucred>,
) -> Result<usize, Errno> {
    let destination = (!addr.is_empty()).then_some(addr);
    if destination.is_some() || with(sock, |u| matches!(u.link, Link::Dgram { .. })) {
        autobind_if_needed(cx, sock, destination)?;
    }
    let (own_rx, outq, connected, shut_wr) = with(sock, |u| {
        let connected = match &u.link {
            Link::Dgram { tx, .. } => Some(tx.clone()),
            _ => None,
        };
        (Rc::downgrade(&u.rx), u.outq.clone(), connected, u.shut_wr)
    });
    // Datagram sends never raise SIGPIPE (only unix_stream_sendmsg sends it)
    if shut_wr {
        return Err(Errno::EPIPE);
    }
    let rx: ChannelRef = if let Some(tx) = connected.as_ref().filter(|_| addr.is_empty()) {
        let Some(rx) = tx.upgrade() else {
            return Err(disconnect_dead_dgram(cx, sock, tx));
        };
        // unix_may_send: even for a previously connected peer, if it has since connected to a
        // third socket it rejects datagrams from this one
        if !rx.borrow().may_receive_from(&own_rx) {
            return Err(Errno::EPERM);
        }
        rx
    } else if addr.is_empty() {
        return Err(Errno::ENOTCONN);
    } else {
        let target = find(cx, sock, addr)?;
        let t = target.borrow();
        let Socket::Unix(p) = &*t else {
            return Err(Errno::ECONNREFUSED);
        };
        if p.ty != SOCK_DGRAM {
            return Err(Errno::EPROTOTYPE);
        }
        // When the peer is connected to another socket it receives only datagrams from that socket
        if let Link::Dgram { tx, .. } = &p.link
            && !Weak::ptr_eq(tx, &own_rx)
        {
            return Err(Errno::EPERM);
        }
        p.rx.clone()
    };
    if data.len() > dgram_max_len(outq.sndbuf()) {
        return Err(Errno::EMSGSIZE);
    }
    loop {
        // A datagram socket may be sending to itself.
        let stamp = with(sock, |u| u.rx.borrow().pass.wants_stamp());
        {
            let mut c = rx.borrow_mut();
            if c.closed {
                drop(c);
                return Err(match connected.as_ref().filter(|_| addr.is_empty()) {
                    Some(tx) => disconnect_dead_dgram(cx, sock, tx),
                    None => Errno::ECONNREFUSED,
                });
            }
            // The receiver has shut down reading (RCV_SHUTDOWN): EPIPE, without SIGPIPE
            if c.eof {
                return Err(Errno::EPIPE);
            }
            // Room in the sender's send buffer (sk_wmem_alloc < sk_sndbuf) and, unless the
            // receiver is connected back to this socket, below max_dgram_qlen (unix_recvq_full).
            if outq.has_room() && !c.holds_back(&own_rx) {
                let cred = packet_cred(cx, declared.as_ref(), stamp || c.pass.wants_stamp());
                let mut p = packet(cx.k(), &rx, data, files, cred, &outq);
                p.time = c.tstamp.on.then(realtime);
                c.push(p);
                return Ok(data.len());
            }
        }
        block_on(cx, nonblock, deadline, &[wake::of(&rx), outq.wake_object()])?;
    }
}

/// unix_dgram_sendmsg: sending to a dead connected peer disconnects the socket, ECONNREFUSED
/// this time and ENOTCONN from then on.
fn disconnect_dead_dgram(
    cx: &mut Cx<'_>,
    sock: &SocketRef,
    tx: &Weak<RefCell<crate::unix::Channel>>,
) -> Errno {
    let dropped = with(sock, |u| {
        if matches!(&u.link, Link::Dgram { tx: t, .. } if Weak::ptr_eq(t, tx)) {
            u.set_dgram_link(Link::None)
        } else {
            Vec::new()
        }
    });
    if !dropped.is_empty() {
        crate::unix::released(cx.k(), dropped);
    }
    Errno::ECONNREFUSED
}

/// Record explicit credentials, or the sender's real IDs when either endpoint requests them.
fn packet_cred(cx: &Cx<'_>, declared: Option<&Ucred>, stamp: bool) -> Ucred {
    declared
        .cloned()
        .or_else(|| stamp.then(|| cx.scm_cred()))
        .unwrap_or(Ucred::UNSTAMPED)
}

fn packet(
    k: &mut Kernel,
    channel: &ChannelRef,
    data: &[u8],
    rights: Option<Rc<SendingRights>>,
    cred: Ucred,
    sender: &Rc<SenderState>,
) -> Packet {
    Packet {
        data: data.to_vec(),
        off: 0,
        fds: rights
            .map(|r| r.into_packet(k, channel))
            .unwrap_or_default(),
        cred,
        from: Vec::new(),
        outq: Some(sender.charge(data.len())),
        time: None,
    }
}

/// `CLOCK_REALTIME` as (seconds, nanoseconds), the clock of Linux's `__net_timestamp`.
fn realtime() -> (i64, i64) {
    appine_hal::clock_gettime(CLOCK_REALTIME).unwrap_or_default()
}

pub(super) fn recv(
    cx: &mut Cx<'_>,
    sock: &SocketRef,
    nonblock: bool,
    max: usize,
    control_len: usize,
    flags: u32,
) -> Result<Message, Errno> {
    let (_, m) = recv_inner(cx, sock, nonblock, max, None, control_len, flags)?;
    Ok(m)
}

/// Receives from an AF_UNIX socket directly into guest `iovecs`: stream bytes are copied to user
/// memory before being consumed from the channel so a copy fault never loses stream data, while a
/// faulting datagram/seqpacket is dropped (as Linux's `unix_dgram_recvmsg` does) unless the fault
/// is `FUSE_RETRY`. Returns `(copied_bytes, message)` with `message.data` empty and `message.len`
/// holding the untruncated length for `MSG_TRUNC`.
pub(super) fn recv_into(
    cx: &mut Cx<'_>,
    sock: &SocketRef,
    nonblock: bool,
    iovecs: &[(u64, usize)],
    control_len: usize,
    flags: u32,
) -> Result<(usize, Message), Errno> {
    let total: usize = iovecs.iter().map(|v| v.1).sum();
    let max = total.min(super::net::MSG_MAX);
    recv_inner(cx, sock, nonblock, max, Some(iovecs), control_len, flags)
}

fn recv_inner(
    cx: &mut Cx<'_>,
    sock: &SocketRef,
    nonblock: bool,
    max: usize,
    iovecs: Option<&[(u64, usize)]>,
    control_len: usize,
    flags: u32,
) -> Result<(usize, Message), Errno> {
    let nonblock = nonblock || flags & MSG_DONTWAIT != 0;
    let peek = flags & MSG_PEEK != 0;
    let (ty, timeout) = with(sock, |u| (u.ty, u.rcvtimeo));
    let deadline = deadline(timeout);
    if let Some(conn) = with(sock, |u| u.host_stream().cloned()) {
        return recv_host_stream(
            cx,
            sock,
            conn,
            (nonblock, peek, deadline),
            max,
            iovecs,
            control_len,
            flags,
        );
    }
    if ty == SOCK_STREAM {
        recv_stream(
            cx,
            sock,
            (nonblock, peek, deadline),
            max,
            iovecs,
            control_len,
            flags,
        )
    } else {
        recv_packet(
            cx,
            sock,
            (nonblock, peek, deadline),
            max,
            iovecs,
            control_len,
        )
    }
}

fn empty_message() -> Message {
    Message {
        data: Vec::new(),
        len: 0,
        addr: Vec::new(),
        control: Vec::new(),
        rights: None,
        flags: 0,
    }
}

fn rx_channel(sock: &SocketRef) -> Result<ChannelRef, Errno> {
    with(sock, |u| match &u.link {
        Link::Listening { .. } | Link::HostListening { .. } => Err(Errno::EINVAL),
        Link::None if u.ty != SOCK_DGRAM => Err(Errno::ENOTCONN),
        _ => Ok(u.receive_queue().clone()),
    })
}

type PendingHostPipe = (Rc<RefCell<Pipe>>, OwnedFd);

/// Translates guest `SCM_RIGHTS` open files into host descriptors for a [`Link::HostStream`].
///
/// Guest `Regular` files (including `memfd_create` and tmpfs files) are duplicated via
/// `F_DUPFD_CLOEXEC` into [`HostFd::Memfd`]. Writable guest `Pipe` ends create a non-blocking host
/// pipe pair whose write end is passed as [`HostFd::Pipe`] and whose read end is returned in
/// `pending_pipes` to attach to the guest pipe only after the host backend accepts the send.
/// Guest dma-bufs pass as the buffer they share ([`HostFd::DmaBuf`]).
fn translate_host_fds(files: Vec<FileRef>) -> Result<(Vec<HostFd>, Vec<PendingHostPipe>), Errno> {
    let mut host_fds = Vec::with_capacity(files.len());
    let mut pending_pipes = Vec::new();
    for file in files {
        let f = file.borrow();
        if f.flags & oflags::O_PATH != 0 {
            return Err(Errno::EBADF);
        }
        match &f.kind {
            FileKind::Regular { file, .. } => {
                let dup = appine_hal::dup_owned(file.as_raw_fd()).map_err(Errno)?;
                let guard = crate::display::pin_shm_file(file.as_raw_fd()).map_err(Errno)?;
                host_fds.push(HostFd::PinnedMemfd(dup, guard));
            }
            FileKind::HostOwned(owned) => {
                let raw = owned.as_raw_fd();
                let st = appine_hal::fstat(raw).map_err(Errno)?;
                if st.st_mode & mode::S_IFMT != mode::S_IFREG {
                    return Err(Errno::EOPNOTSUPP);
                }
                let dup = appine_hal::dup_owned(raw).map_err(Errno)?;
                host_fds.push(HostFd::Memfd(dup));
            }
            FileKind::Pipe(end) => {
                if !end.write {
                    return Err(Errno::EOPNOTSUPP);
                }
                let (host_read, host_write) = appine_hal::pipe_nonblock().map_err(Errno)?;
                pending_pipes.push((end.pipe.clone(), host_read));
                host_fds.push(HostFd::Pipe(host_write));
            }
            FileKind::DmaBuf(dmabuf) => host_fds.push(HostFd::DmaBuf(dmabuf.clone())),
            _ => return Err(Errno::EOPNOTSUPP),
        }
    }
    Ok((host_fds, pending_pipes))
}

fn host_fd_to_file(fd: HostFd) -> FileRef {
    match fd {
        HostFd::Memfd(owned) | HostFd::PinnedMemfd(owned, _) => OpenFile::with_path(
            FileKind::HostOwned(owned),
            oflags::O_RDONLY | oflags::O_LARGEFILE,
            Some(Rc::from(b"/memfd:wayland-host (deleted)".as_slice())),
        ),
        HostFd::Pipe(owned) => OpenFile::new(
            FileKind::HostOwned(owned),
            oflags::O_WRONLY | oflags::O_LARGEFILE,
        ),
        // Read-only: the access mode of the file it came from is not known
        HostFd::DmaBuf(dmabuf) => OpenFile::new(
            FileKind::DmaBuf(dmabuf),
            oflags::O_RDONLY | oflags::O_LARGEFILE,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn send_host_stream(
    cx: &mut Cx<'_>,
    sock: &SocketRef,
    conn: Arc<dyn DisplayConnection>,
    nonblock: bool,
    deadline: Option<Instant>,
    data: &[u8],
    files: Vec<FileRef>,
    flags: u32,
) -> Result<usize, Errno> {
    let (mut host_fds, mut pending_pipes) = translate_host_fds(files)?;
    let mut done = 0;
    loop {
        let shut_wr = with(sock, |u| match &u.link {
            Link::HostStream { shut_wr, .. } => *shut_wr,
            _ => true,
        });
        if shut_wr {
            return if done > 0 {
                Ok(done)
            } else {
                Err(epipe(cx, flags))
            };
        }
        match conn.send(&data[done..], &mut host_fds) {
            Ok(n) => {
                if !pending_pipes.is_empty() && host_fds.is_empty() {
                    for (pipe, host_read) in pending_pipes.drain(..) {
                        pipe.borrow_mut().attach_external_source(host_read);
                        request_wake_object(crate::pipe::object(&pipe));
                    }
                }
                done += n;
                if done == data.len() && host_fds.is_empty() {
                    return Ok(done);
                }
                if n == 0
                    && let Err(e) = block_host_stream(cx, sock, &conn, nonblock, deadline, POLLOUT)
                {
                    return if done > 0 { Ok(done) } else { Err(e) };
                }
            }
            Err(Errno::EAGAIN) => {
                if let Err(e) = block_host_stream(cx, sock, &conn, nonblock, deadline, POLLOUT) {
                    return if done > 0 { Ok(done) } else { Err(e) };
                }
            }
            Err(Errno::EPIPE) => {
                return if done > 0 {
                    Ok(done)
                } else {
                    Err(epipe(cx, flags))
                };
            }
            Err(e) => {
                return if done > 0 { Ok(done) } else { Err(e) };
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn recv_host_stream(
    cx: &mut Cx<'_>,
    sock: &SocketRef,
    conn: Arc<dyn DisplayConnection>,
    (nonblock, peek, deadline): (bool, bool, Option<Instant>),
    max: usize,
    mut iovecs: Option<&[(u64, usize)]>,
    control_len: usize,
    flags: u32,
) -> Result<(usize, Message), Errno> {
    if peek {
        return Err(Errno::EOPNOTSUPP);
    }
    let target = if flags & MSG_WAITALL != 0 {
        max
    } else {
        with(sock, |u| u.opts.rcvlowat()).min(max)
    };
    let max_fds = control_len
        .saturating_sub(CMSG_HDR)
        .div_euclid(4)
        .min(SCM_MAX_FD);
    let mut part: Option<Received> = None;
    let mut iov_offset = 0;
    let finish = |cx: &mut Cx<'_>, r: Received| {
        let pass = with(sock, |u| u.receive_queue().borrow().pass);
        Ok((
            r.len,
            deliver(cx, r, false, pass, Tstamp::default(), control_len),
        ))
    };
    loop {
        let (shut_rd, from, peer_cred) = with(sock, |u| {
            let (shut_rd, from) = match &u.link {
                Link::HostStream {
                    shut_rd, peer_addr, ..
                } => (*shut_rd, peer_addr.borrow().clone()),
                _ => (true, Vec::new()),
            };
            (shut_rd, from, u.peer_cred.clone())
        });
        if shut_rd {
            return match part.take() {
                Some(r) => finish(cx, r),
                None => Ok((0, empty_message())),
            };
        }
        let copied = part.as_ref().map_or(0, |r| r.len);
        let room = max - copied;
        match conn.recv(room, max_fds) {
            Ok(msg) if msg.data.is_empty() && msg.fds.is_empty() => {
                return match part.take() {
                    Some(r) => finish(cx, r),
                    None => Ok((0, empty_message())),
                };
            }
            Ok(msg) => {
                let (n, short_fault) = if let Some(vecs) = &mut iovecs {
                    match super::net::scatter_partial(cx, vecs, &mut iov_offset, &msg.data) {
                        Ok(n) => (n, n < msg.data.len()),
                        Err(e) => {
                            return match part.take() {
                                Some(r) => finish(cx, r),
                                None => Err(e),
                            };
                        }
                    }
                } else {
                    (msg.data.len(), false)
                };
                let fds: Vec<FileRef> = msg.fds.into_iter().map(host_fd_to_file).collect();
                let has_fds = !fds.is_empty();
                let r = match part.take() {
                    Some(mut p) => {
                        if iovecs.is_none() {
                            p.data.extend_from_slice(&msg.data);
                        }
                        p.len += n;
                        p.fds.extend(fds);
                        p
                    }
                    None => Received {
                        data: if iovecs.is_none() {
                            msg.data
                        } else {
                            Vec::new()
                        },
                        len: n,
                        fds,
                        cred: peer_cred.unwrap_or(Ucred::UNSTAMPED),
                        from,
                        time: None,
                    },
                };
                if short_fault || has_fds || r.len >= target || nonblock {
                    return finish(cx, r);
                }
                part = Some(r);
            }
            Err(Errno::EAGAIN) => {
                if part.is_some() && (nonblock || flags & MSG_WAITALL == 0) {
                    return finish(cx, part.take().unwrap());
                }
                if let Err(e) = block_host_stream(cx, sock, &conn, nonblock, deadline, POLLIN) {
                    return match part.take() {
                        Some(r) => finish(cx, r),
                        None => Err(e),
                    };
                }
            }
            Err(e) => {
                return match part.take() {
                    Some(r) => finish(cx, r),
                    None => Err(e),
                };
            }
        }
    }
}

fn block_host_stream(
    cx: &mut Cx<'_>,
    sock: &SocketRef,
    conn: &Arc<dyn DisplayConnection>,
    nonblock: bool,
    deadline: Option<Instant>,
    want: i16,
) -> Result<(), Errno> {
    if nonblock || deadline.is_some_and(|d| Instant::now() >= d) {
        return Err(Errno::EAGAIN);
    }
    if cx.interrupted() {
        return Err(if deadline.is_some() {
            Errno::EINTR
        } else {
            Errno::ERESTARTSYS
        });
    }
    let own = with(sock, |u| wake::of(&u.rx));
    if let Some(fd) = conn.wake_raw_fd() {
        if conn.drain_wake() || conn.readiness() & (want | POLLERR | POLLHUP | POLLRDHUP) != 0 {
            return Ok(());
        }
        let mut pfds = [(fd, POLLIN, 0)];
        cx.wait_objects(deadline, &mut pfds, wake::FILE, &[own])
    } else {
        cx.wait_objects(deadline, &mut [], wake::FILE, &[own])
    }
}

fn recv_stream(
    cx: &mut Cx<'_>,
    sock: &SocketRef,
    (nonblock, peek, deadline): (bool, bool, Option<Instant>),
    max: usize,
    mut iovecs: Option<&[(u64, usize)]>,
    control_len: usize,
    flags: u32,
) -> Result<(usize, Message), Errno> {
    // Linux's sock_rcvlowat(sk, flags & MSG_WAITALL, size): non-peek reads wait for at least
    // min(SO_RCVLOWAT, max) bytes (or max under MSG_WAITALL) unless EOF, reset, rights, cred
    // change, nonblocking/timeout or a signal ends the wait early.
    let target = if peek {
        0
    } else if flags & MSG_WAITALL != 0 {
        max
    } else {
        with(sock, |u| u.opts.rcvlowat()).min(max)
    };
    // Bytes and ancillary data already read while filling up to `target`.
    let mut part: Option<Received> = None;
    // Once this read takes credentials, their boundary survives a wait and any later option change.
    let mut checked_cred = None;
    let mut iov_offset = 0;
    let rx = rx_channel(sock)?;
    let finish = |cx: &mut Cx<'_>, r: Received| {
        let pass = rx.borrow().pass;
        Ok((
            r.len,
            deliver(cx, r, false, pass, Tstamp::default(), control_len),
        ))
    };
    loop {
        let copied = part.as_ref().map_or(0, |r| r.len);
        let room = max - copied;
        let mut c = rx.borrow_mut();
        let check_stamp = checked_cred.is_some() || c.pass.wants_stamp();
        let queued = !c.packets.is_empty();
        if checked_cred
            .as_ref()
            .is_some_and(|cred| c.packets.front().is_some_and(|h| &h.cred != cred))
        {
            drop(c);
            return finish(cx, part.unwrap());
        }
        let (mut taken, short_fault) = if let Some(vecs) = &mut iovecs {
            // Guest writes (including stack growth) run under the BKL. A FUSE miss returns
            // FUSE_RETRY here. The page fill runs after the channel borrow is released.
            match c.read_stream_to(room, peek, check_stamp, |bytes| {
                super::net::scatter_partial(cx, vecs, &mut iov_offset, bytes)
            }) {
                Ok(r) => r,
                Err(e) => {
                    drop(c);
                    return match part {
                        Some(r) => finish(cx, r),
                        None => Err(e),
                    };
                }
            }
        } else {
            (c.read_stream(room, peek, check_stamp), false)
        };
        if taken.len != 0 || !taken.fds.is_empty() || (room == 0 && queued) {
            drop(c);
            taken.len += copied;
            if check_stamp {
                checked_cred = Some(taken.cred.clone());
            }
            let mut r = match part.take() {
                Some(mut p) => {
                    p.data.extend_from_slice(&taken.data);
                    p.len = taken.len;
                    p.fds.extend(taken.fds);
                    p
                }
                None => taken,
            };
            r.cred = checked_cred.clone().unwrap_or(Ucred::UNSTAMPED);
            if short_fault || peek || r.len >= target || !r.fds.is_empty() {
                return finish(cx, r);
            }
            part = Some(r);
            continue;
        }
        // A partial result leaves ECONNRESET pending for the next read.
        let reset = if part.is_some() {
            c.reset
        } else {
            c.take_reset()
        };
        let eof = c.eof;
        drop(c);
        if reset {
            return match part.take() {
                Some(r) => finish(cx, r),
                None => Err(Errno::ECONNRESET),
            };
        }
        if eof {
            return match part.take() {
                Some(r) => finish(cx, r),
                None => Ok((0, empty_message())),
            };
        }
        if let Err(e) = block(cx, nonblock, deadline, &rx) {
            return match part.take() {
                Some(r) => finish(cx, r),
                None => Err(e),
            };
        }
    }
}

fn recv_packet(
    cx: &mut Cx<'_>,
    sock: &SocketRef,
    (nonblock, peek, deadline): (bool, bool, Option<Instant>),
    max: usize,
    iovecs: Option<&[(u64, usize)]>,
    control_len: usize,
) -> Result<(usize, Message), Errno> {
    loop {
        let rx = rx_channel(sock)?;
        let mut c = rx.borrow_mut();
        if c.take_reset() {
            return Err(Errno::ECONNRESET);
        }
        if let Some(head) = c.packets.front() {
            let n = head.data.len().min(max);
            let buffered = if let Some(vecs) = iovecs {
                if let Err(e) = super::net::scatter(vecs, 0, &head.data[..n], |dst, bytes| {
                    cx.mm().write(dst, bytes)
                }) {
                    if !peek && e != Errno::FUSE_RETRY {
                        let dropped = c.read_packet(0, false).unwrap();
                        drop(c);
                        if !dropped.fds.is_empty() {
                            crate::unix::released(cx.k(), dropped.fds);
                        }
                    }
                    return Err(e);
                }
                0
            } else {
                max
            };
            let pass = c.pass;
            let tstamp = c.tstamp;
            // A datagram queued before SO_TIMESTAMP was turned on gets the time it is first read,
            // kept for later reads (Linux's __sock_recv_timestamp stamps the skb then).
            if tstamp.on
                && let Some(p) = c.packets.front_mut()
            {
                p.time.get_or_insert_with(realtime);
            }
            let r = c.read_packet(buffered, peek).unwrap();
            let truncated = n < r.len;
            drop(c);
            return Ok((n, deliver(cx, r, truncated, pass, tstamp, control_len)));
        }
        let eof = c.eof;
        drop(c);
        if eof {
            return Ok((0, empty_message()));
        }
        block(cx, nonblock, deadline, &rx)?;
    }
}

/// Hands the data read to the guest: attaches the credentials and reserves slots for passed files
/// into the current process's fd table, as Linux's `scm_recv` fills a control buffer of
/// `control_len` bytes: the receive time for a datagram or seqpacket reader with `SO_TIMESTAMP`
/// (`__sock_recv_timestamp`), then the credentials, each cut to what fits (`put_cmsg`), then as
/// many files as fit after a header (`scm_detach_fds`), then a complete SCM_PIDFD. Missing space
/// sets `MSG_CTRUNC`.
fn deliver(
    cx: &mut Cx<'_>,
    r: Received,
    truncated: bool,
    pass: Pass,
    tstamp: Tstamp,
    control_len: usize,
) -> Message {
    let mut control = Vec::new();
    let mut room = control_len;
    let mut out_flags = if truncated { MSG_TRUNC } else { 0 };
    if tstamp.on {
        let (ty, data) = tstamp.cmsg(r.time.unwrap_or_else(realtime));
        super::net::put_cmsg(
            &mut control,
            &mut room,
            &mut out_flags,
            SOL_SOCKET,
            ty,
            &data,
        );
    }
    if pass.cred {
        // pid and IDs as the receiver sees them (Linux's scm_recv uses pid_vnr, from_kuid_munged)
        let data = r.cred.encode(&cx.pid_ns(), &cx.cred());
        super::net::put_cmsg(
            &mut control,
            &mut room,
            &mut out_flags,
            SOL_SOCKET,
            SCM_CREDENTIALS,
            &data,
        );
    }
    let mut pending = crate::unix::PendingRights::new(&cx.t.fds);
    if !r.fds.is_empty() {
        let fit = room.saturating_sub(CMSG_HDR) / 4;
        let mut fds = Vec::new();
        let mut files = r.fds.into_iter();
        let mut dropped = Vec::new();
        for file in files.by_ref().take(fit) {
            let Ok(fd) = cx.reserve_fd() else {
                dropped.push(file);
                break;
            };
            pending.push(fd, file, false);
            fds.extend_from_slice(&fd.to_le_bytes());
        }
        dropped.extend(files);
        if !dropped.is_empty() {
            out_flags |= MSG_CTRUNC;
            crate::unix::released(cx.k(), dropped);
        }
        if !fds.is_empty() {
            super::net::put_cmsg(
                &mut control,
                &mut room,
                &mut out_flags,
                SOL_SOCKET,
                SCM_RIGHTS,
                &fds,
            );
        }
    }
    if pass.pidfd {
        if room < CMSG_HDR + size_of::<i32>() {
            out_flags |= MSG_CTRUNC;
        } else if r.cred.pid.tgid != 0 {
            // scm_pidfd_recv puts the negative errno in the cmsg when pidfd creation fails.
            let fd = r
                .cred
                .pid
                .file(cx.kr())
                .and_then(|file| {
                    let fd = cx.reserve_fd()?;
                    cx.record_opener(&file);
                    pending.push(fd, file, true);
                    Ok(fd)
                })
                .unwrap_or_else(|e| -e.0);
            super::net::put_cmsg(
                &mut control,
                &mut room,
                &mut out_flags,
                SOL_SOCKET,
                SCM_PIDFD,
                &fd.to_le_bytes(),
            );
        }
    }
    let rights = pending.track(cx.k());
    Message {
        data: r.data,
        len: r.len,
        addr: r.from,
        control,
        flags: out_flags,
        rights,
    }
}

// ---- Options and shutdown ----

/// `privileged` is (`CAP_NET_ADMIN` in the initial user namespace, whether a priority outside
/// 0..=6 is allowed), for [`SockOpts::set`](crate::net::SockOpts::set).
pub(super) fn setsockopt(
    u: &mut UnixSocket,
    level: i32,
    name: i32,
    value: &[u8],
    (admin, net_admin): (bool, bool),
) -> Result<(), Errno> {
    if level != SOL_SOCKET {
        return Err(Errno::EOPNOTSUPP);
    }
    match name {
        SO_PASSCRED => {
            u.receive_queue().borrow_mut().pass.cred =
                value.get(..4).ok_or(Errno::EINVAL)? != [0; 4]
        }
        SO_PASSPIDFD => {
            u.receive_queue().borrow_mut().pass.pidfd =
                value.get(..4).ok_or(Errno::EINVAL)? != [0; 4]
        }
        SO_RCVTIMEO => u.rcvtimeo = timeval(value)?,
        SO_SNDTIMEO => u.sndtimeo = timeval(value)?,
        SO_TIMESTAMP_OLD | SO_TIMESTAMPNS_OLD | SO_TIMESTAMP_NEW | SO_TIMESTAMPNS_NEW => {
            let on = value.get(..4).ok_or(Errno::EINVAL)? != [0; 4];
            u.receive_queue().borrow_mut().tstamp.set(name, on)
        }
        // Read-only options (Linux's sk_setsockopt checks optlen < sizeof(int) before ENOPROTOOPT)
        SO_SNDLOWAT | SO_ACCEPTCONN | SO_PEERCRED | SO_PEERPIDFD => {
            value.get(..4).ok_or(Errno::EINVAL)?;
            return Err(Errno::ENOPROTOOPT);
        }
        // Generic SOL_SOCKET options; SO_SNDBUF / SO_SNDBUFFORCE also update live sender capacity
        // and wake blocked writers / POLLOUT waiters.
        _ => {
            u.opts.set(name, value, admin, net_admin)?;
            if matches!(name, SO_SNDBUF | SO_SNDBUFFORCE) {
                u.outq.set_sndbuf(u.opts.sndbuf());
            }
        }
    }
    Ok(())
}

/// SO_PEERPIDFD uses the shared syscall copyout path to publish its descriptor.
/// `pid_ns` and `cred` are the caller's pid namespace and credentials: `SO_PEERCRED`'s pid and IDs
/// are translated by them (Linux's `cred_to_ucred`).
pub(super) fn getsockopt(
    u: &UnixSocket,
    level: i32,
    name: i32,
    pid_ns: &crate::pidns::PidNs,
    cred: &crate::cred::Cred,
) -> Result<Vec<u8>, Errno> {
    if level != SOL_SOCKET {
        return Err(Errno::EOPNOTSUPP);
    }
    let int = |v: i32| v.to_le_bytes().to_vec();
    Ok(match name {
        SO_TYPE => int(u.ty),
        SO_PROTOCOL => int(0),
        // A connection reset by the peer, reported once (sock_error)
        SO_ERROR => {
            if u.receive_queue().borrow_mut().take_reset() {
                int(Errno::ECONNRESET.0)
            } else {
                int(0)
            }
        }
        SO_DOMAIN => int(AF_UNIX),
        SO_PASSCRED => int(u.receive_queue().borrow().pass.cred as i32),
        SO_PASSPIDFD => int(u.receive_queue().borrow().pass.pidfd as i32),
        SO_TIMESTAMP_OLD | SO_TIMESTAMPNS_OLD | SO_TIMESTAMP_NEW | SO_TIMESTAMPNS_NEW => {
            int(u.receive_queue().borrow().tstamp.get(name) as i32)
        }
        SO_ACCEPTCONN => {
            int(matches!(u.link, Link::Listening { .. } | Link::HostListening { .. }) as i32)
        }
        SO_RCVTIMEO => encode_timeval(u.rcvtimeo),
        SO_SNDTIMEO => encode_timeval(u.sndtimeo),
        // A listener's are its own, recorded at listen; without a peer, as Linux's cred_to_ucred
        // without credentials: pid 0, uid and gid -1
        SO_PEERCRED => peer_cred(u)
            .map_or_else(
                || {
                    let mut bytes = [u8::MAX; 12];
                    bytes[..4].fill(0);
                    bytes
                },
                |c| c.encode(pid_ns, cred),
            )
            .to_vec(),
        _ => return u.opts.get(name).ok_or(Errno::ENOPROTOOPT),
    })
}

/// The listener records the task that last called listen.
pub(super) fn peer_cred(u: &UnixSocket) -> Option<&Ucred> {
    match &u.link {
        Link::Listening { cred, .. } | Link::HostListening { cred, .. } => Some(cred),
        _ => u.peer_cred.as_ref(),
    }
}

fn encode_timeval(t: Option<Duration>) -> Vec<u8> {
    let t = t.unwrap_or_default();
    let mut b = (t.as_secs() as i64).to_le_bytes().to_vec();
    b.extend_from_slice(&(t.subsec_micros() as i64).to_le_bytes());
    b
}

pub(super) fn sockname(u: &UnixSocket, peer: bool) -> Result<Vec<u8>, Errno> {
    if peer {
        u.peer_name().ok_or(Errno::ENOTCONN)
    } else {
        Ok(u.name())
    }
}

pub(super) fn shutdown(u: &mut UnixSocket, how: i32) -> Result<(), Errno> {
    // Linux 6.1's unix_shutdown records the flags on any socket, connected or not
    if !(0..=2).contains(&how) {
        return Err(Errno::EINVAL);
    }
    u.shutdown(how);
    Ok(())
}

// ---- Addresses and waiting ----

/// An address given by the guest.
enum Addr<'a> {
    /// Only the address family: bind autobinds.
    Unnamed,
    /// A path (without the trailing NUL).
    Path(&'a [u8]),
    /// An abstract address: all bytes of `sun_path`.
    Abstract(&'a [u8]),
}

/// Finds the socket bound at an address (abstract addresses are looked up in the network
/// namespace of `sock`).
fn find(cx: &Cx<'_>, sock: &SocketRef, addr: &[u8]) -> Result<SocketRef, Errno> {
    let name = match parse(addr)? {
        Addr::Unnamed => return Err(Errno::EINVAL),
        Addr::Abstract(p) => {
            let (net, ty) = with(sock, |u| (u.net_id(), u.ty));
            Name::Abstract(net, ty, p.to_vec())
        }
        Addr::Path(p) => {
            let node = lookup_at(cx, AT_FDCWD, p, true)?;
            let vfs = cx.vfs()?;
            // Linux's unix_find_bsd checks MAY_WRITE before S_ISSOCK (EACCES before ECONNREFUSED)
            let ino = match node {
                Node::Fuse(_, f) => {
                    vfs.fuse_permission(&cx.cred(), f, crate::cred::MAY_WRITE)?;
                    if vfs.fuse().get(f).ok_or(Errno::ENOTCONN)?.kind() != mode::S_IFSOCK {
                        return Err(Errno::ECONNREFUSED);
                    }
                    return cx
                        .kr()
                        .unix
                        .lookup(&Name::Path(crate::vfs::fuse::key(f)))
                        .ok_or(Errno::ECONNREFUSED);
                }
                Node::Pseudo(_, p) => {
                    let st = crate::pseudo::stat(&cx.view(&vfs), &p)?;
                    cx.cred().permission(&st, crate::cred::MAY_WRITE)?;
                    return Err(Errno::ECONNREFUSED);
                }
                Node::Store(_, ino) => ino,
                // The socket file behind an overlay's node (in the upper layer when it was
                // bound through the overlay)
                Node::Overlay(_, o) => vfs.overlay().node(o).real(),
            };
            let st = vfs.store().stat(ino)?;
            cx.cred().permission(&st, crate::cred::MAY_WRITE)?;
            if st.mode & mode::S_IFMT != mode::S_IFSOCK {
                return Err(Errno::ECONNREFUSED);
            }
            Name::Path(ino)
        }
    };
    cx.kr().unix.lookup(&name).ok_or(Errno::ECONNREFUSED)
}

fn parse(addr: &[u8]) -> Result<Addr<'_>, Errno> {
    if addr.len() < 2 || addr.len() > SOCKADDR_UN_LEN {
        return Err(Errno::EINVAL);
    }
    if u16::from_le_bytes([addr[0], addr[1]]) as i32 != AF_UNIX {
        return Err(Errno::EINVAL);
    }
    let path = &addr[2..];
    Ok(match path.first() {
        None => Addr::Unnamed,
        Some(0) => Addr::Abstract(path),
        Some(_) => Addr::Path(&path[..path.iter().position(|&b| b == 0).unwrap_or(path.len())]),
    })
}

/// Borrows the internal state of an AF_UNIX socket.
fn with<R>(sock: &SocketRef, f: impl FnOnce(&mut UnixSocket) -> R) -> R {
    match &mut *sock.borrow_mut() {
        Socket::Unix(u) => f(u),
        _ => unreachable!("not an AF_UNIX socket"),
    }
}

fn deadline(timeout: Option<Duration>) -> Option<Instant> {
    timeout.map(|t| Instant::now() + t)
}

/// The common part of blocking operations: EAGAIN when nonblocking or timed out; on a signal,
/// EINTR when `SO_RCVTIMEO`/`SO_SNDTIMEO` set a deadline and ERESTARTSYS otherwise (Linux's
/// `sock_intr_errno`), so a timed wait is never restarted with its whole timeout again; otherwise
/// wait until some thread changes the state of channel `on` (a listening socket's connection
/// queue is recorded on its receive queue).
fn block(
    cx: &mut Cx<'_>,
    nonblock: bool,
    deadline: Option<Instant>,
    on: &ChannelRef,
) -> Result<(), Errno> {
    block_on(cx, nonblock, deadline, &[wake::of(on)])
}

fn block_on(
    cx: &mut Cx<'_>,
    nonblock: bool,
    deadline: Option<Instant>,
    objects: &[wake::Object],
) -> Result<(), Errno> {
    if nonblock || deadline.is_some_and(|d| Instant::now() >= d) {
        return Err(Errno::EAGAIN);
    }
    if cx.interrupted() {
        return Err(if deadline.is_some() {
            Errno::EINTR
        } else {
            Errno::ERESTARTSYS
        });
    }
    cx.wait_objects(deadline, &mut [], wake::FILE, objects)
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::fd::{FdTable, FileKind, OpenFile, oflags};
    use crate::kernel::{Kernel, Shared};
    use crate::mm::Mm;
    use crate::process::{RLIMIT_NOFILE, ThreadGroup, Tier};
    use crate::signal::SigHandlers;
    use crate::task::{FsContext, Task, TaskState};
    use crate::vfs::{INIT_MNT_NS, MntNs, Node};

    #[test]
    fn accept4_and_scm_rights_respect_lowered_nr_open() {
        let shared = Arc::new(Shared::new(Kernel::new(Tier::Interpreter)));
        let _cpu = {
            let mut k = shared.lock();
            let group = Rc::new(RefCell::new(ThreadGroup::new(
                10,
                1,
                Rc::new(RefCell::new(SigHandlers::default())),
            )));
            group.borrow_mut().rlimits[RLIMIT_NOFILE as usize] = (4096, 4096);
            let mm = Mm::new().into_shared();
            let fds = Rc::new(RefCell::new(FdTable::with_host_stdio()));
            let fs = Rc::new(RefCell::new(FsContext {
                root: Node::ROOT,
                cwd: Node::ROOT,
                umask: 0o022,
                mnt_ns: MntNs::standalone(INIT_MNT_NS, crate::cred::UserNs::init()),
            }));
            let cpu = unsafe { appine_engine::Cpu::new(mm.borrow().mmu()) };
            let state = TaskState {
                mm,
                fds,
                fs,
                group: group.clone(),
                vfs: None,
                altstack: Default::default(),
                clear_child_tid: 0,
                vfork_done: None,
                restart: None,
                fast_sleep: None,
                sem_undo: Rc::new(crate::ipc::SemUndo::new()),
            };
            let task = Task::new(10, 10, &cpu, state, k.init_ns.clone(), 0, [0; 16]).unwrap();
            group.borrow_mut().threads.push(10);
            k.groups.insert(10, group);
            k.tasks.insert(10, task.clone());

            let mut t = task.state.borrow_mut();
            let mut cx = Cx::new(&shared, k, &task, &mut t);

            // Set up a listening AF_UNIX stream socket with two pending client connections.
            let srv: SocketRef = Rc::new(RefCell::new(socket(SOCK_STREAM, 0).unwrap()));
            let mut addr = (AF_UNIX as u16).to_le_bytes().to_vec();
            addr.extend_from_slice(b"\0nr-open-reserve-test");
            bind(&mut cx, &srv, &addr).unwrap();
            with(&srv, |u| listen(u, 4, cx.ucred())).unwrap();
            let srv_fd = cx
                .install_fd(OpenFile::new(FileKind::Socket(srv), oflags::O_RDWR), true)
                .unwrap();

            let mut clients = Vec::new();
            for _ in 0..2 {
                let cli: SocketRef = Rc::new(RefCell::new(socket(SOCK_STREAM, 0).unwrap()));
                connect(&mut cx, &cli, true, &addr).unwrap();
                clients.push(cli);
            }

            // Lower nr_open to 64 while RLIMIT_NOFILE stays 4096, and occupy all slots 0..64.
            cx.k().nr_open = 64;
            let filler = cx.fds().get(1).unwrap();
            let mut spare = -1;
            for fd in 0..64 {
                if cx.fds().get(fd).is_err() {
                    assert_eq!(cx.install_fd(filler.clone(), true), Ok(fd));
                    spare = fd;
                }
            }
            assert!(spare >= 0);
            assert_eq!(cx.fds().capacity(), 64);

            let accept = |cx: &mut Cx<'_>| {
                super::super::net::accept4(cx, srv_fd, 0, 0, oflags::O_NONBLOCK | oflags::O_CLOEXEC)
            };
            let recv = |cx: &mut Cx<'_>, byte: u8, fds: Vec<FileRef>| {
                deliver(
                    cx,
                    Received {
                        data: vec![byte],
                        len: 1,
                        fds,
                        cred: Ucred::UNSTAMPED,
                        from: Vec::new(),
                        time: None,
                    },
                    false,
                    Pass::default(),
                    Tstamp::default(),
                    64,
                )
            };

            // accept4 must fail with EMFILE and keep table capacity at 64.
            assert_eq!(accept(&mut cx), Err(Errno::EMFILE));
            assert_eq!(cx.fds().capacity(), 64);

            // SCM_RIGHTS with 0 free slots < 64 sets MSG_CTRUNC and delivers no descriptors.
            let msg = recv(&mut cx, b'x', vec![filler.clone(), filler.clone()]);
            assert_ne!(msg.flags & MSG_CTRUNC, 0);
            assert!(msg.control.is_empty());
            assert!(msg.rights.is_none());
            assert_eq!(cx.fds().capacity(), 64);

            // Free one slot below 64: SCM_RIGHTS reserves that slot and truncates the second fd.
            cx.fds_mut().close(spare).unwrap();
            let msg = recv(&mut cx, b'y', vec![filler.clone(), filler.clone()]);
            assert_ne!(msg.flags & MSG_CTRUNC, 0);
            assert_eq!(msg.control.len(), CMSG_HDR + 4 + 4); // 16-byte header + 1 fd + 4-byte align
            assert_eq!(
                i32::from_le_bytes(msg.control[CMSG_HDR..CMSG_HDR + 4].try_into().unwrap()),
                spare
            );
            assert_eq!(cx.fds().capacity(), 64);
            // Dropping PendingRights unreserves `spare` cleanly.
            drop(msg.rights);
            assert_eq!(cx.fds().get(64).err(), Some(Errno::EBADF));

            // Now accept4 succeeds in `spare` without expanding past 64.
            assert_eq!(accept(&mut cx), Ok(spare as u64));
            assert_eq!(cx.fds().capacity(), 64);

            // Expanding across 128 with nr_open = 192 caps capacity at 192 (not 256) for both
            // accept4 and SCM_RIGHTS.
            cx.k().nr_open = 192;
            for fd in 64..128 {
                assert_eq!(cx.install_fd(filler.clone(), true), Ok(fd));
            }
            assert_eq!(cx.fds().capacity(), 128);
            assert_eq!(accept(&mut cx), Ok(128));
            assert_eq!(cx.fds().capacity(), 192);

            for fd in 129..192 {
                assert_eq!(cx.install_fd(filler.clone(), true), Ok(fd));
            }
            let msg = recv(&mut cx, b'z', vec![filler.clone()]);
            assert_ne!(msg.flags & MSG_CTRUNC, 0);
            assert!(msg.control.is_empty());
            assert!(msg.rights.is_none());
            assert_eq!(cx.fds().capacity(), 192);

            drop(clients);
            drop(cx);
            cpu
        };
    }

    const SO_RCVLOWAT: i32 = 18;

    pub(in crate::syscall) fn with_test_cx(f: impl FnOnce(&mut Cx<'_>, &Rc<Task>)) {
        let mut k = Kernel::new(Tier::Interpreter);
        let (_, _, _cpu) = crate::pseudo::tests::add_task(&mut k, 10, 0, true, b"");
        let shared = Arc::new(Shared::new(k));
        let k = shared.lock();
        let task = k.tasks[&10].clone();
        let mut state = task.state.borrow_mut();
        let mut cx = Cx::new(&shared, k, &task, &mut state);
        f(&mut cx, &task);
    }

    fn pair_refs(cx: &Cx<'_>, ty: i32) -> (SocketRef, SocketRef) {
        let (a, b) = pair(cx, ty, 0).unwrap();
        (Rc::new(RefCell::new(a)), Rc::new(RefCell::new(b)))
    }

    fn set_int_opt(sock: &SocketRef, name: i32, val: i32) {
        with(sock, |u| {
            setsockopt(u, SOL_SOCKET, name, &val.to_le_bytes(), (false, false)).unwrap();
        });
    }

    fn get_int_opt(cx: &Cx<'_>, sock: &SocketRef, name: i32) -> i32 {
        let raw = with(sock, |u| {
            getsockopt(u, SOL_SOCKET, name, &cx.pid_ns(), &cx.cred()).unwrap()
        });
        i32::from_le_bytes(raw.try_into().unwrap())
    }

    fn abs_addr(name: &[u8]) -> Vec<u8> {
        let mut addr = unnamed();
        addr.push(0);
        addr.extend_from_slice(name);
        addr
    }

    #[test]
    fn peerpidfd_copyout_rolls_back_both_faults_and_handles_short_optlen() {
        const PROT_READ: u32 = 1;
        const PROT_RW: u32 = 3;
        const TEST_BASE: u64 = 0x4000_0000;
        const FD_LEN: i32 = size_of::<i32>() as i32;

        with_test_cx(|cx, _| {
            let (sock, _peer) = pair_refs(cx, SOCK_STREAM);
            let socket_fd = cx
                .install_fd(OpenFile::new(FileKind::Socket(sock), oflags::O_RDWR), false)
                .unwrap();
            let first_free = cx.reserve_fd().unwrap();
            cx.fds_mut().unreserve(first_free);
            let page = appine_engine::PAGE_SIZE;
            cx.mm_mut()
                .map_anonymous(TEST_BASE, page * 2, PROT_RW)
                .unwrap();
            super::super::put(cx, TEST_BASE, FD_LEN.to_le_bytes()).unwrap();
            let get = |cx: &mut Cx<'_>, value| {
                super::super::net::getsockopt(
                    cx,
                    socket_fd,
                    SOL_SOCKET,
                    SO_PEERPIDFD,
                    value,
                    TEST_BASE,
                )
            };
            assert_eq!(get(cx, 0), Err(Errno::EFAULT));
            cx.mm_mut().mprotect(TEST_BASE, page, PROT_READ).unwrap();
            assert_eq!(get(cx, TEST_BASE + page), Err(Errno::EFAULT));
            cx.mm_mut().mprotect(TEST_BASE, page, PROT_RW).unwrap();

            // Linux 6.12 copies min(optlen, 4) bytes and still installs the cloexec pidfd.
            for room in [0, 1, 2, 3, FD_LEN, FD_LEN * 2] {
                super::super::put(cx, TEST_BASE, room.to_le_bytes()).unwrap();
                let value_addr = if room == 0 { 0 } else { TEST_BASE + page };
                assert_eq!(get(cx, value_addr), Ok(0));
                let out_len = i32::from_le_bytes(super::super::get(cx, TEST_BASE).unwrap());
                assert_eq!(out_len, room.min(FD_LEN));
                let fd = first_free;
                if room > 0 {
                    let mut raw = [0u8; size_of::<i32>()];
                    cx.mm()
                        .read(
                            crate::uaccess::UserSlice::new(value_addr, out_len as usize),
                            &mut raw[..out_len as usize],
                        )
                        .unwrap();
                    assert_eq!(
                        &raw[..out_len as usize],
                        &fd.to_le_bytes()[..out_len as usize]
                    );
                }
                assert_eq!(cx.fds().cloexec(fd), Ok(true));
                let file = cx.fds().get(fd).unwrap();
                assert_eq!(file.borrow().flags, oflags::O_RDWR);
                assert!(
                    matches!(&file.borrow().kind, FileKind::Pidfd(p) if Rc::ptr_eq(&p.group(cx.kr()).unwrap(), &cx.t.group))
                );
                cx.fds_mut().close(fd).unwrap();
            }
        });
    }

    #[test]
    fn faulty_control_copyout_releases_rights_and_pidfd() {
        use super::super::{get, net, put};
        const PROT_RW: u32 = 3;
        const TEST_HEADER: u64 = 0x4000_0000;
        const MSGHDR_CONTROL_OFF: u64 = 32;
        const MSGHDR_CONTROLLEN_OFF: u64 = 40;
        const MSGHDR_FLAGS_OFF: u64 = 48;
        const CONTROL_BUF_OFF: u64 = 64;

        with_test_cx(|cx, _| {
            let (sender, receiver) = pair_refs(cx, SOCK_DGRAM);
            set_int_opt(&receiver, SO_PASSPIDFD, 1);
            let fd = cx
                .install_fd(
                    OpenFile::new(FileKind::Socket(receiver), oflags::O_RDWR),
                    false,
                )
                .unwrap();
            let mut control = Vec::new();
            let mut room = CONTROL_BUF_OFF as usize;
            let mut flags = 0;
            net::put_cmsg(
                &mut control,
                &mut room,
                &mut flags,
                SOL_SOCKET,
                SCM_RIGHTS,
                &fd.to_le_bytes(),
            );
            send(cx, &sender, true, &[], &[], &control, 0).unwrap();

            let page = appine_engine::PAGE_SIZE;
            cx.mm_mut()
                .map_anonymous(TEST_HEADER, page, PROT_RW)
                .unwrap();
            let capacity = (control.len() * 2) as u64;
            put(
                cx,
                TEST_HEADER + MSGHDR_CONTROL_OFF,
                (TEST_HEADER + page).to_le_bytes(),
            )
            .unwrap();
            put(
                cx,
                TEST_HEADER + MSGHDR_CONTROLLEN_OFF,
                capacity.to_le_bytes(),
            )
            .unwrap();
            let next = cx.reserve_fd().unwrap();
            cx.fds_mut().unreserve(next);
            assert_eq!(net::recvmsg(cx, fd, TEST_HEADER, MSG_PEEK), Ok(0));
            assert_eq!(
                u32::from_le_bytes(get(cx, TEST_HEADER + MSGHDR_FLAGS_OFF).unwrap()),
                MSG_CTRUNC
            );
            assert_eq!(
                u64::from_le_bytes(get(cx, TEST_HEADER + MSGHDR_CONTROLLEN_OFF).unwrap()),
                0
            );

            // The same datagram now fits and reuses both consecutive slots.
            let buffer = TEST_HEADER + CONTROL_BUF_OFF;
            put(cx, TEST_HEADER + MSGHDR_CONTROL_OFF, buffer.to_le_bytes()).unwrap();
            put(
                cx,
                TEST_HEADER + MSGHDR_CONTROLLEN_OFF,
                capacity.to_le_bytes(),
            )
            .unwrap();
            assert_eq!(net::recvmsg(cx, fd, TEST_HEADER, 0), Ok(0));
            let data = buffer + CMSG_HDR as u64;
            assert_eq!(i32::from_le_bytes(get(cx, data).unwrap()), next);
            assert_eq!(
                i32::from_le_bytes(get(cx, data + control.len() as u64).unwrap()),
                next + 1
            );
            assert_eq!(cx.fds().cloexec(next), Ok(false));
            assert_eq!(cx.fds().cloexec(next + 1), Ok(true));
        });
    }

    #[test]
    fn pidfd_delivery_reserves_until_copyout_and_rejects_reaped_identity() {
        with_test_cx(|cx, _| {
            let (sender, receiver) = pair_refs(cx, SOCK_DGRAM);
            set_int_opt(&receiver, SO_PASSPIDFD, 1);
            send(cx, &sender, true, b"x", &[], &[], 0).unwrap();
            let first_free = cx.reserve_fd().unwrap();
            cx.fds_mut().unreserve(first_free);
            let peek =
                |cx: &mut Cx<'_>, room| recv(cx, &receiver, true, 1, room, MSG_PEEK).unwrap();
            let pidfd = |m: &Message| {
                i32::from_le_bytes(m.control[CMSG_HDR..CMSG_HDR + 4].try_into().unwrap())
            };
            for room in [0, 8, 16, 18] {
                let m = peek(cx, room);
                assert_eq!(m.flags, MSG_CTRUNC);
                assert!(m.control.is_empty());
            }
            let m = peek(cx, CMSG_HDR + 4);
            assert_eq!(pidfd(&m), first_free);
            assert_eq!(cx.fds().get(first_free).err(), Some(Errno::EBADF));
            let second = peek(cx, CMSG_HDR + 4);
            assert_ne!(pidfd(&m), pidfd(&second));
            drop((m, second));
            let m = peek(cx, CMSG_HDR + 4);
            assert_eq!(pidfd(&m), first_free);
            m.rights.unwrap().install(&mut cx.fds_mut(), false);
            assert_eq!(cx.fds().cloexec(first_free), Ok(true));
            let tgid = cx.tgid();
            cx.k().groups.remove(&tgid);
            let m = peek(cx, CMSG_HDR + 4);
            assert_eq!((pidfd(&m), m.flags), (-Errno::EINVAL.0, 0));
            assert!(m.rights.is_none());
        });
    }

    #[test]
    fn seqpacket_epipe_omits_sigpipe_while_stream_raises_it() {
        use crate::process::Signal;

        with_test_cx(|cx, task| {
            // SOCK_SEQPACKET: EPIPE without SIGPIPE on peer close, peer SHUT_RD, and local SHUT_WR.
            for mode in 0..3 {
                let (a, b) = pair_refs(cx, SOCK_SEQPACKET);
                match mode {
                    0 => drop(b),
                    1 => with(&b, |u| shutdown(u, 0).unwrap()),
                    _ => with(&a, |u| shutdown(u, 1).unwrap()),
                }
                assert_eq!(send(cx, &a, true, b"x", &[], &[], 0), Err(Errno::EPIPE));
                assert_eq!(task.pending.borrow().set() & Signal::PIPE.bit(), 0);
            }

            // SOCK_STREAM: EPIPE raises SIGPIPE when MSG_NOSIGNAL is not set.
            let (a, b) = pair_refs(cx, SOCK_STREAM);
            drop(b);
            assert_eq!(send(cx, &a, true, b"x", &[], &[], 0), Err(Errno::EPIPE));
            assert_ne!(task.pending.borrow().set() & Signal::PIPE.bit(), 0);
        });
    }

    #[test]
    fn sndbuf_enforces_stream_truesize_dgram_max_len_and_sender_isolation() {
        const SO_RCVBUF: i32 = 8;

        with_test_cx(|cx, _| {
            // Stream: SO_SNDBUF=4096 (doubled to 8192) chunks at 4032 B and fills at 8064 B / 9728 outq.
            let (a, b) = pair_refs(cx, SOCK_STREAM);
            set_int_opt(&a, SO_SNDBUF, 4096);
            assert_eq!(get_int_opt(cx, &a, SO_SNDBUF), 8192);
            let big = vec![0x41u8; 65536];
            assert_eq!(send(cx, &a, true, &big, &[], &[], 0), Ok(8064));
            assert_eq!(with(&a, |u| u.outq()), 9728);
            assert_eq!(with(&b, |u| u.unread()), Some(8064));
            assert_eq!(send(cx, &a, true, b"x", &[], &[], 0), Err(Errno::EAGAIN));
            // Raising SO_SNDBUF immediately restores send room and POLLOUT.
            set_int_opt(&a, SO_SNDBUF, 65536);
            assert_eq!(send(cx, &a, true, b"y", &[], &[], 0), Ok(1));

            // Stream 1-byte writes at default SO_SNDBUF cap at 278 packets by truesize (213504 >= 212992)
            // while FIONREAD reports exact payload bytes (278).
            let (a2, b2) = pair_refs(cx, SOCK_STREAM);
            // Shrinking receiver SO_RCVBUF has no effect on AF_UNIX queueing.
            set_int_opt(&b2, SO_RCVBUF, 1);
            let mut ones = 0;
            while send(cx, &a2, true, b"x", &[], &[], 0) == Ok(1) {
                ones += 1;
            }
            assert_eq!(ones, 278);
            assert_eq!(with(&a2, |u| u.outq()), 278 * 768);
            assert_eq!(with(&b2, |u| u.unread()), Some(278));

            // Default stream send(524288) queues 6 * 36544 = 219264 bytes (outq = 222720).
            let (a3, _b3) = pair_refs(cx, SOCK_STREAM);
            let huge = vec![0x42u8; 524_288];
            assert_eq!(send(cx, &a3, true, &huge, &[], &[], 0), Ok(219_264));
            assert_eq!(with(&a3, |u| u.outq()), 222_720);

            // Datagram & seqpacket: dynamic dgram_max_len = sk_sndbuf - 32.
            for ty in [SOCK_DGRAM, SOCK_SEQPACKET] {
                let (a, b) = pair_refs(cx, ty);
                set_int_opt(&a, SO_SNDBUF, 1);
                assert_eq!(
                    send(cx, &a, true, &vec![0u8; 4577], &[], &[], 0),
                    Err(Errno::EMSGSIZE)
                );
                assert_eq!(send(cx, &a, true, &vec![0u8; 4576], &[], &[], 0), Ok(4576));
                let _ = recv(cx, &b, true, 8192, 0, 0).unwrap();
            }

            // Datagram multi-sender & multi-receiver per-sender accounting.
            let srv1: SocketRef = Rc::new(RefCell::new(socket(SOCK_DGRAM, 0).unwrap()));
            let srv2: SocketRef = Rc::new(RefCell::new(socket(SOCK_DGRAM, 0).unwrap()));
            let a_srv1 = abs_addr(b"sndbuf-ms-1");
            let a_srv2 = abs_addr(b"sndbuf-ms-2");
            bind(cx, &srv1, &a_srv1).unwrap();
            bind(cx, &srv2, &a_srv2).unwrap();

            let c1: SocketRef = Rc::new(RefCell::new(socket(SOCK_DGRAM, 0).unwrap()));
            let c2: SocketRef = Rc::new(RefCell::new(socket(SOCK_DGRAM, 0).unwrap()));
            set_int_opt(&c1, SO_SNDBUF, 1);
            let blk = [0u8; 1024];
            assert_eq!(send(cx, &c1, true, &blk, &a_srv1, &[], 0), Ok(1024));
            assert_eq!(send(cx, &c1, true, &blk, &a_srv1, &[], 0), Ok(1024));
            assert_eq!(
                send(cx, &c1, true, &blk, &a_srv1, &[], 0),
                Err(Errno::EAGAIN)
            );
            // Same sender cannot send to a second receiver while its own outq is full.
            assert_eq!(
                send(cx, &c1, true, &blk, &a_srv2, &[], 0),
                Err(Errno::EAGAIN)
            );
            // A second sender with default SO_SNDBUF can still send to srv1.
            assert_eq!(send(cx, &c2, true, &blk, &a_srv1, &[], 0), Ok(1024));
        });
    }

    #[test]
    fn stream_scatter_keeps_iovec_progress_and_pending_reset() {
        with_test_cx(|cx, _| {
            let (a, b) = pair_refs(cx, SOCK_STREAM);
            let page = appine_engine::PAGE_SIZE;
            let base = 0x4000_0000;
            cx.mm_mut().map_anonymous(base, 2 * page, 3).unwrap();
            let head = [1; 64];
            let body = [2; 8192];
            send(cx, &a, true, &head, &[], &[], 0).unwrap();
            send(cx, &a, true, &body, &[], &[], 0).unwrap();
            let rx = rx_channel(&b).unwrap();
            rx.borrow_mut().reset = true;
            set_int_opt(&b, SO_RCVLOWAT, 8192);
            let vecs = [(0, 0), (base, 17), (base + 17, 8241)];
            let valid = (2 * page) as usize;
            for flags in [MSG_PEEK, MSG_WAITALL] {
                let (n, r) = recv_into(cx, &b, true, &vecs, 0, flags).unwrap();
                assert_eq!((n, r.len, r.data.capacity()), (valid, valid, 0));
                let mut data = vec![0; valid];
                cx.mm()
                    .read(crate::uaccess::UserSlice::new(base, valid), &mut data)
                    .unwrap();
                assert_eq!(&data[..64], &head);
                assert_eq!(&data[64..], &body[..valid - 64]);
                assert!(rx.borrow().reset);
            }
            let (n, _) = recv_into(cx, &b, true, &[(base, 128)], 0, MSG_WAITALL).unwrap();
            assert_eq!(n, 8256 - valid);
            assert_eq!(
                recv_into(cx, &b, true, &[(base, 1)], 0, 0).err(),
                Some(Errno::ECONNRESET)
            );
            assert!(!rx.borrow().reset);
        });
    }

    #[test]
    fn unix_payload_faults_preserve_retry_and_drop_only_consuming_records() {
        use crate::mm::{Fill, FillPages, flags};
        with_test_cx(|cx, _| {
            let page = appine_engine::PAGE_SIZE;
            let host = appine_hal::memfd(c"unix-recv-test").unwrap();
            host.set_len(page).unwrap();
            let fill = Rc::new(Fill {
                shared: false,
                source: OpenFile::new(FileKind::Host(-1), oflags::O_RDWR),
                pages: FillPages::new(host, page),
            });
            let cold = cx
                .mm_mut()
                .mmap_fill(0, page, 3, flags::MAP_PRIVATE, (fill, 0))
                .unwrap();
            for ty in [SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET] {
                let (a, b) = pair_refs(cx, ty);
                send(cx, &a, true, b"queued", &[], &[], 0).unwrap();
                let rx = rx_channel(&b).unwrap();
                // The received right is the last external reference to a socket in its own
                // inbox. Merely dropping the record's file vector would leak that cycle.
                let (tx, cyclic) = pair_refs(cx, SOCK_STREAM);
                send(cx, &tx, true, b"x", &[], &[], 0).unwrap();
                let inbox = rx_channel(&cyclic).unwrap();
                let file = OpenFile::new(FileKind::Socket(cyclic), oflags::O_RDWR);
                let weak = Rc::downgrade(&file);
                for channel in [&inbox, &rx] {
                    let rights = SendingRights::track(cx.k(), vec![file.clone()]).unwrap();
                    let files = rights.into_packet(cx.k(), channel);
                    channel.borrow_mut().packets[0].fds = files;
                }
                drop((file, tx, inbox));
                let charge = with(&a, |u| u.outq());
                for (addr, flags, error) in [
                    (cold, MSG_PEEK, Errno::FUSE_RETRY),
                    (cold, 0, Errno::FUSE_RETRY),
                    (0, MSG_PEEK, Errno::EFAULT),
                ] {
                    assert_eq!(
                        recv_into(cx, &b, true, &[(addr, 6)], 0, flags).err(),
                        Some(error)
                    );
                    assert_eq!(with(&a, |u| u.outq()), charge);
                    let c = rx.borrow();
                    assert_eq!((c.bytes, c.arrivals, c.taken), (6, 1, 0));
                    assert_eq!(c.packets[0].fds.len(), 1);
                }
                assert_eq!(
                    recv_into(cx, &b, true, &[(0, 6)], 0, 0).err(),
                    Some(Errno::EFAULT)
                );
                if ty == SOCK_STREAM {
                    assert_eq!(rx.borrow().bytes, 6);
                    assert!(weak.upgrade().is_some());
                    assert_eq!(recv(cx, &b, true, 6, 0, 0).unwrap().data, b"queued");
                } else {
                    assert!(rx.borrow().packets.is_empty());
                    assert_eq!(rx.borrow().taken, u64::from(ty == SOCK_DGRAM));
                    send(cx, &a, true, b"", &[], &[], 0).unwrap();
                    assert_eq!(recv_into(cx, &b, true, &[], 0, 0).unwrap().0, 0);
                    send(cx, &a, true, b"hello", &[], &[], 0).unwrap();
                    for flags in [MSG_PEEK, 0] {
                        let (n, r) = recv_into(cx, &b, true, &[], 0, flags | MSG_TRUNC).unwrap();
                        assert_eq!((n, r.len, r.flags & MSG_TRUNC), (0, 5, MSG_TRUNC));
                    }
                }
                assert!(weak.upgrade().is_none());
                assert_eq!(with(&a, |u| u.outq()), 0);
            }
            assert!(crate::mm::take_wanted().is_some());
        });
    }

    #[test]
    fn rcvlowat_stream_nonblock_peek_eof_and_dgram_ignored() {
        with_test_cx(|cx, _| {
            let (a, b) = pair_refs(cx, SOCK_STREAM);
            set_int_opt(&b, SO_RCVLOWAT, 10);
            assert_eq!(get_int_opt(cx, &b, SO_RCVLOWAT), 10);
            send(cx, &a, true, b"12345", &[], &[], 0).unwrap();
            // Linux AF_UNIX unix_poll reports POLLIN regardless of SO_RCVLOWAT.
            assert_ne!(with(&b, |u| u.readiness()) & 0x001, 0);
            // MSG_PEEK returns queued bytes immediately without waiting for SO_RCVLOWAT.
            assert_eq!(recv(cx, &b, false, 20, 0, MSG_PEEK).unwrap().data, b"12345");
            // Nonblocking recv returns queued bytes immediately even when below SO_RCVLOWAT.
            assert_eq!(recv(cx, &b, true, 20, 0, 0).unwrap().data, b"12345");
            // Blocking recv with max <= queued returns immediately (target = min(lowat, max)).
            send(cx, &a, true, b"abcde", &[], &[], 0).unwrap();
            assert_eq!(recv(cx, &b, false, 4, 0, 0).unwrap().data, b"abcd");
            // EOF finishes blocking recv below SO_RCVLOWAT.
            with(&a, |u| shutdown(u, 1).unwrap());
            assert_eq!(recv(cx, &b, false, 20, 0, 0).unwrap().data, b"e");
            assert_eq!(recv(cx, &b, false, 20, 0, 0).unwrap().data, b"");

            // Datagram and seqpacket ignore SO_RCVLOWAT.
            for ty in [SOCK_DGRAM, SOCK_SEQPACKET] {
                let (a, b) = pair_refs(cx, ty);
                set_int_opt(&b, SO_RCVLOWAT, 10);
                send(cx, &a, true, b"hello", &[], &[], 0).unwrap();
                assert_eq!(recv(cx, &b, false, 20, 0, 0).unwrap().data, b"hello");
            }
        });
    }

    #[test]
    fn so_timestamp_stamps_datagrams_at_send_and_follows_linux_flags() {
        // The control messages as (level, type, payload).
        fn cmsgs(control: &[u8]) -> Vec<(i32, i32, Vec<u8>)> {
            let mut out = Vec::new();
            let mut off = 0;
            while off + CMSG_HDR <= control.len() {
                let h = &control[off..];
                let len = u64::from_le_bytes(h[..8].try_into().unwrap()) as usize;
                let level = i32::from_le_bytes(h[8..12].try_into().unwrap());
                let ty = i32::from_le_bytes(h[12..16].try_into().unwrap());
                out.push((level, ty, h[CMSG_HDR..len].to_vec()));
                off += len.next_multiple_of(8);
            }
            out
        }
        // A timestamp payload in nanoseconds, its second field scaled by `unit`.
        fn nanos(data: &[u8], unit: i128) -> i128 {
            let sec = i64::from_le_bytes(data[..8].try_into().unwrap()) as i128;
            let frac = i64::from_le_bytes(data[8..16].try_into().unwrap()) as i128;
            sec * 1_000_000_000 + frac * unit
        }
        let now = || {
            let (sec, nsec) = realtime();
            sec as i128 * 1_000_000_000 + nsec as i128
        };
        const NAMES: [i32; 4] = [
            SO_TIMESTAMP_OLD,
            SO_TIMESTAMPNS_OLD,
            SO_TIMESTAMP_NEW,
            SO_TIMESTAMPNS_NEW,
        ];

        with_test_cx(|cx, _| {
            // getsockopt after each setsockopt, as Linux's sk_getsockopt reports the flags.
            let (a, b) = pair_refs(cx, SOCK_DGRAM);
            let get = |cx: &Cx<'_>| NAMES.map(|n| get_int_opt(cx, &b, n));
            assert_eq!(get(cx), [0, 0, 0, 0]);
            set_int_opt(&b, SO_TIMESTAMPNS_NEW, 1);
            assert_eq!(get(cx), [0, 0, 1, 1]);
            set_int_opt(&b, SO_TIMESTAMP_NEW, 1);
            assert_eq!(get(cx), [0, 0, 1, 0]);
            set_int_opt(&b, SO_TIMESTAMPNS_OLD, 1);
            assert_eq!(get(cx), [0, 1, 0, 0]);
            set_int_opt(&b, SO_TIMESTAMP_OLD, 0);
            assert_eq!(get(cx), [0, 0, 0, 0]);
            assert_eq!(
                with(&b, |u| setsockopt(
                    u,
                    SOL_SOCKET,
                    SO_TIMESTAMP_OLD,
                    &[1, 0],
                    (false, false)
                )),
                Err(Errno::EINVAL)
            );

            // SO_TIMESTAMP: a timeval taken at send, ahead of SCM_CREDENTIALS.
            set_int_opt(&b, SO_TIMESTAMP_OLD, 1);
            set_int_opt(&b, SO_PASSCRED, 1);
            let before = now();
            send(cx, &a, true, b"one", &[], &[], 0).unwrap();
            let sent = now();
            std::thread::sleep(Duration::from_millis(2));
            let m = recv(cx, &b, true, 16, 128, 0).unwrap();
            assert_eq!(m.data, b"one");
            let c = cmsgs(&m.control);
            assert_eq!(c.len(), 2);
            assert_eq!(
                (c[0].0, c[0].1, c[0].2.len()),
                (SOL_SOCKET, SO_TIMESTAMP_OLD, 16)
            );
            let t = nanos(&c[0].2, 1000);
            assert!(
                (before / 1000 * 1000..=sent).contains(&t),
                "{before} <= {t} <= {sent}"
            );
            assert_eq!((c[1].0, c[1].1), (SOL_SOCKET, SCM_CREDENTIALS));

            // No room for the payload: the header is cut to what fits and MSG_CTRUNC is set.
            send(cx, &a, true, b"two", &[], &[], 0).unwrap();
            let m = recv(cx, &b, true, 16, CMSG_HDR, 0).unwrap();
            assert_eq!(
                (m.control.len(), m.flags & MSG_CTRUNC),
                (CMSG_HDR, MSG_CTRUNC)
            );
            set_int_opt(&b, SO_PASSCRED, 0);

            // A datagram queued while the option was off is stamped when first read and keeps that
            // time; SO_TIMESTAMPNS_NEW gives nanoseconds.
            set_int_opt(&b, SO_TIMESTAMP_OLD, 0);
            send(cx, &a, true, b"three", &[], &[], 0).unwrap();
            set_int_opt(&b, SO_TIMESTAMPNS_NEW, 1);
            let before = now();
            let peeked = recv(cx, &b, true, 16, 64, MSG_PEEK).unwrap();
            let c = cmsgs(&peeked.control);
            assert_eq!((c.len(), c[0].1), (1, SO_TIMESTAMPNS_NEW));
            assert!(nanos(&c[0].2, 1) >= before);
            let m = recv(cx, &b, true, 16, 64, 0).unwrap();
            assert_eq!(m.control, peeked.control);

            // Seqpacket records are stamped too; stream reads carry no timestamp.
            let (a, b) = pair_refs(cx, SOCK_SEQPACKET);
            set_int_opt(&b, SO_TIMESTAMPNS_OLD, 1);
            send(cx, &a, true, b"rec", &[], &[], 0).unwrap();
            let c = cmsgs(&recv(cx, &b, true, 16, 64, 0).unwrap().control);
            assert_eq!((c.len(), c[0].1), (1, SO_TIMESTAMPNS_OLD));
            let (a, b) = pair_refs(cx, SOCK_STREAM);
            set_int_opt(&b, SO_TIMESTAMP_OLD, 1);
            assert_eq!(get_int_opt(cx, &b, SO_TIMESTAMP_OLD), 1);
            send(cx, &a, true, b"bytes", &[], &[], 0).unwrap();
            assert!(recv(cx, &b, true, 16, 64, 0).unwrap().control.is_empty());
        });
    }
}
