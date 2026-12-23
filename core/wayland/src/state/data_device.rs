//! `wl_data_device_manager`, `wl_data_device`, `wl_data_source`, and `wl_data_offer` clipboard
//! protocol handlers and off-lock bounded pipe I/O helpers.

use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use appine_kernel::display::HostFd;

use crate::protocol::{wl_data_device, wl_data_device_manager, wl_data_offer, wl_data_source};
use crate::scene::DisplaySink;
use crate::wire::WireEncoder;

use super::{
    CompositorEffects, CompositorState, Msg, ObjectKind, ProtoError, ProtoResult,
    floor_char_boundary,
};

/// Maximum UTF-8 clipboard payload transferred in either direction (1 MiB).
pub const MAX_CLIPBOARD_BYTES: usize = 1024 * 1024;

/// Maximum MIME types remembered per `wl_data_source` to bound client memory.
const MAX_SOURCE_MIMES: usize = 128;

/// Maximum byte length of a single MIME type string echoed over Wayland wire events.
const MAX_MIME_BYTES: usize = 1024;

/// Timeout for asynchronous clipboard pipe reads/writes before aborting a stalled transfer.
const CLIPBOARD_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Preferred UTF-8 text MIME types in selection priority order.
const TEXT_MIME_TYPES: &[&str] = &[
    "text/plain;charset=utf-8",
    "UTF8_STRING",
    "TEXT",
    "text/plain",
];

/// Per-`wl_data_source` offered MIME list.
#[derive(Default)]
pub(super) struct DataSourceState {
    pub(super) mime_types: Vec<String>,
}

/// Origin backing a server-allocated `wl_data_offer`.
#[derive(Clone)]
pub(super) enum OfferOrigin {
    Host { epoch: u64, text: Arc<[u8]> },
    Guest { client_id: u64, source_id: u32 },
}

/// Per-`wl_data_offer` state owned by the receiving client.
pub(super) struct DataOfferState {
    pub(super) origin: OfferOrigin,
    pub(super) mime_types: Vec<String>,
}

/// Active seat clipboard selection.
#[derive(Default)]
pub(super) enum ClipboardSelection {
    #[default]
    None,
    Host {
        epoch: u64,
        text: Arc<[u8]>,
    },
    Guest {
        client_id: u64,
        source_id: u32,
        mime_types: Vec<String>,
    },
}

/// Pending asynchronous read of a guest's clipboard `wl_data_source.send` pipe.
pub(crate) struct GuestClipboardRead {
    pub(crate) read_fd: OwnedFd,
    pub(crate) generation: u64,
}

/// Pending asynchronous write of host clipboard UTF-8 bytes into a guest's `wl_data_offer.receive`
/// pipe.
pub(crate) struct HostClipboardWrite {
    pub(crate) write_fd: OwnedFd,
    pub(crate) data: Arc<[u8]>,
}

/// Blocks `SIGPIPE` on the calling thread so writing to a closed guest clipboard pipe returns
/// `EPIPE` instead of terminating the host process (Android ART does not ignore `SIGPIPE`).
pub(crate) fn block_sigpipe_on_thread() {
    // SAFETY: `sigemptyset`, `sigaddset`, and `pthread_sigmask` operate on thread-local signal
    // state with valid stack-allocated `sigset_t`.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGPIPE);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
    }
}

fn is_text_mime(mime: &str) -> bool {
    TEXT_MIME_TYPES.contains(&mime)
}

fn select_text_mime(mimes: &[String]) -> Option<&'static str> {
    TEXT_MIME_TYPES
        .iter()
        .copied()
        .find(|&preferred| mimes.iter().any(|m| m == preferred))
}

/// The host fd to write an offer's data to: none for a guest dma-buf, which takes no writes.
fn unwrap_host_fd(fd: HostFd) -> Option<OwnedFd> {
    match fd {
        HostFd::Pipe(owned) | HostFd::Memfd(owned) | HostFd::PinnedMemfd(owned, _) => Some(owned),
        HostFd::DmaBuf(_) => None,
    }
}

enum PollStep {
    Ready(libc::c_short),
    Retry,
    Stop,
}

/// Waits up to 50 ms (bounded by `deadline`) for `events` on `raw_fd`.
fn poll_fd_step(raw_fd: libc::c_int, events: libc::c_short, deadline: Instant) -> PollStep {
    let now = Instant::now();
    if now >= deadline {
        return PollStep::Stop;
    }
    let remaining_ms = deadline.duration_since(now).as_millis().min(50) as i32;
    let mut pfd = libc::pollfd {
        fd: raw_fd,
        events,
        revents: 0,
    };
    // SAFETY: `pfd` points to one valid `pollfd` struct.
    let pr = unsafe { libc::poll(&mut pfd, 1, remaining_ms.max(1)) };
    if pr < 0 {
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if err == libc::EINTR {
            PollStep::Retry
        } else {
            PollStep::Stop
        }
    } else if pr == 0 {
        PollStep::Retry
    } else {
        PollStep::Ready(pfd.revents)
    }
}

/// Drains a guest clipboard pipe off the compositor lock, forwarding valid UTF-8 text to `sink`
/// only if `generation` is still current and the compositor has not stopped.
pub(crate) fn read_guest_clipboard_pipe(
    read_fd: OwnedFd,
    generation: u64,
    current_gen: Arc<AtomicU64>,
    stopped: Arc<AtomicBool>,
    sink: Arc<dyn DisplaySink>,
) {
    appine_hal::set_thread_name("appine-clip-rx");
    let raw = read_fd.as_raw_fd();
    let deadline = Instant::now() + CLIPBOARD_IO_TIMEOUT;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];

    loop {
        if stopped.load(Ordering::Acquire) || current_gen.load(Ordering::Acquire) != generation {
            return;
        }
        match poll_fd_step(raw, libc::POLLIN, deadline) {
            PollStep::Stop => return,
            PollStep::Retry => continue,
            PollStep::Ready(_) => {}
        }

        let mut hit_eof = false;
        loop {
            let cap_left = MAX_CLIPBOARD_BYTES.saturating_sub(buf.len());
            if cap_left == 0 {
                hit_eof = true;
                break;
            }
            let want = chunk.len().min(cap_left);
            // SAFETY: `chunk` is a valid writable buffer of length `want`.
            let n = unsafe { libc::read(raw, chunk.as_mut_ptr().cast(), want) };
            if n > 0 {
                buf.extend_from_slice(&chunk[..n as usize]);
                if buf.len() >= MAX_CLIPBOARD_BYTES {
                    hit_eof = true;
                    break;
                }
            } else if n == 0 {
                hit_eof = true;
                break;
            } else {
                let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == libc::EINTR {
                    continue;
                }
                if err == libc::EAGAIN || err == libc::EWOULDBLOCK {
                    break;
                }
                return;
            }
        }

        if hit_eof {
            break;
        }
    }

    drop(read_fd);

    if stopped.load(Ordering::Acquire) || current_gen.load(Ordering::Acquire) != generation {
        return;
    }

    let text = match String::from_utf8(buf) {
        Ok(s) => s,
        Err(e) => {
            // If truncated at MAX_CLIPBOARD_BYTES mid-codepoint, drop trailing incomplete bytes
            // cleanly; otherwise fall back to lossy UTF-8 decoding.
            let valid_up_to = e.utf8_error().valid_up_to();
            let bytes = e.into_bytes();
            if bytes.len() == MAX_CLIPBOARD_BYTES && bytes.len() - valid_up_to < 4 {
                String::from_utf8(bytes[..valid_up_to].to_vec()).unwrap_or_default()
            } else {
                String::from_utf8_lossy(&bytes).into_owned()
            }
        }
    };
    sink.on_guest_clipboard(text);
}

/// Attempts an immediate non-blocking write of `data` into `write_fd`. Returns the remaining
/// unwritten offset if the pipe buffer filled up (`EAGAIN`), or `None` once finished/errored.
pub(crate) fn try_write_clipboard_now(write_fd: &OwnedFd, data: &[u8]) -> Option<usize> {
    block_sigpipe_on_thread();
    let raw = write_fd.as_raw_fd();
    let mut off = 0usize;
    while off < data.len() {
        // SAFETY: `data[off..]` is valid readable memory.
        let n = unsafe {
            libc::write(
                raw,
                data[off..].as_ptr().cast(),
                data.len().saturating_sub(off),
            )
        };
        if n > 0 {
            off += n as usize;
        } else if n < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::EINTR {
                continue;
            }
            if err == libc::EAGAIN || err == libc::EWOULDBLOCK {
                return Some(off);
            }
            return None;
        } else {
            return None;
        }
    }
    None
}

/// Finishes writing `data[start_off..]` to a non-blocking host clipboard pipe on a short-lived
/// worker thread with a bounded timeout.
pub(crate) fn finish_write_clipboard_pipe(
    write_fd: OwnedFd,
    data: Arc<[u8]>,
    mut off: usize,
    stopped: Arc<AtomicBool>,
) {
    appine_hal::set_thread_name("appine-clip-tx");
    block_sigpipe_on_thread();
    let raw = write_fd.as_raw_fd();
    let deadline = Instant::now() + CLIPBOARD_IO_TIMEOUT;

    while off < data.len() {
        if stopped.load(Ordering::Acquire) {
            return;
        }
        let revents = match poll_fd_step(raw, libc::POLLOUT, deadline) {
            PollStep::Stop => return,
            PollStep::Retry => continue,
            PollStep::Ready(r) => r,
        };
        if (revents & (libc::POLLERR | libc::POLLHUP)) != 0 {
            return;
        }
        // SAFETY: `data[off..]` is valid readable memory.
        let n = unsafe {
            libc::write(
                raw,
                data[off..].as_ptr().cast(),
                data.len().saturating_sub(off),
            )
        };
        if n > 0 {
            off += n as usize;
        } else if n < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::EINTR || err == libc::EAGAIN || err == libc::EWOULDBLOCK {
                continue;
            }
            return;
        } else {
            return;
        }
    }
}

impl CompositorState {
    pub(super) fn handle_data_device_manager(
        &mut self,
        client_id: u64,
        mgr_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        match opcode {
            wl_data_device_manager::REQ_CREATE_DATA_SOURCE => {
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(mgr_id, payload, &mut client.rx_fds);
                let source_id = msg.new_id()?;
                msg.finish()?;
                if client.alloc_object(source_id, ObjectKind::DataSource) {
                    client
                        .data_sources
                        .insert(source_id, DataSourceState::default());
                }
                Ok(())
            }
            wl_data_device_manager::REQ_GET_DATA_DEVICE => {
                let is_focused = self
                    .keyboard_focus
                    .is_some_and(|k| k.client_id == client_id);
                let dev_id = {
                    let client = self.client_mut(client_id);
                    let mut msg = Msg::new(mgr_id, payload, &mut client.rx_fds);
                    let dev_id = msg.new_id()?;
                    let seat_id = msg.object()?;
                    msg.finish()?;
                    if !matches!(client.objects.get(&seat_id), Some(ObjectKind::Seat { .. })) {
                        return Err(ProtoError::invalid_object("wl_seat", seat_id));
                    }
                    if !client.alloc_object(dev_id, ObjectKind::DataDevice) {
                        return Ok(());
                    }
                    client.data_devices.push(dev_id);
                    dev_id
                };
                if is_focused && !matches!(self.selection, ClipboardSelection::None) {
                    self.send_selection_to_device(client_id, dev_id);
                }
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(
                mgr_id,
                "wl_data_device_manager",
                opcode,
            )),
        }
    }

    pub(super) fn handle_data_device(
        &mut self,
        client_id: u64,
        dev_id: u32,
        opcode: u16,
        payload: &[u8],
        effects: &mut CompositorEffects,
    ) -> ProtoResult {
        match opcode {
            wl_data_device::REQ_START_DRAG => {
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(dev_id, payload, &mut client.rx_fds);
                let (source_id, _origin_id, _icon_id, _serial) =
                    (msg.object()?, msg.object()?, msg.object()?, msg.u32()?);
                msg.finish()?;
                if source_id != 0
                    && matches!(client.objects.get(&source_id), Some(ObjectKind::DataSource))
                {
                    client.send(WireEncoder::new(source_id, wl_data_source::EVT_CANCELLED));
                }
                Ok(())
            }
            wl_data_device::REQ_SET_SELECTION => {
                let source_id = {
                    let client = self.client_mut(client_id);
                    let mut msg = Msg::new(dev_id, payload, &mut client.rx_fds);
                    let (source_id, _serial) = (msg.object()?, msg.u32()?);
                    msg.finish()?;
                    if source_id != 0 && !client.data_sources.contains_key(&source_id) {
                        return Err(ProtoError::invalid_object("wl_data_source", source_id));
                    }
                    source_id
                };

                // Only the keyboard-focused client may claim or clear clipboard selection.
                if self.keyboard_focus.is_none_or(|k| k.client_id != client_id) {
                    if source_id != 0
                        && let Some(client) = self.clients.get(&client_id)
                    {
                        client.send(WireEncoder::new(source_id, wl_data_source::EVT_CANCELLED));
                    }
                    return Ok(());
                }

                if source_id == 0 {
                    self.cancel_guest_selection(None);
                    self.host_clipboard_epoch = self.host_clipboard_epoch.wrapping_add(1);
                    self.guest_clipboard_gen.fetch_add(1, Ordering::AcqRel);
                    self.selection = ClipboardSelection::None;
                    self.send_selection_to_client(client_id);
                    return Ok(());
                }

                let mime_types = self
                    .clients
                    .get(&client_id)
                    .and_then(|c| c.data_sources.get(&source_id))
                    .map(|s| s.mime_types.clone())
                    .unwrap_or_default();

                self.cancel_guest_selection(Some((client_id, source_id)));
                self.host_clipboard_epoch = self.host_clipboard_epoch.wrapping_add(1);
                let generation = self.guest_clipboard_gen.fetch_add(1, Ordering::AcqRel) + 1;

                self.selection = ClipboardSelection::Guest {
                    client_id,
                    source_id,
                    mime_types: mime_types.clone(),
                };
                self.send_selection_to_client(client_id);

                // Synchronize UTF-8 text to the host clipboard asynchronously off the compositor
                // loop.
                if let Some(mime) = select_text_mime(&mime_types)
                    && let Ok((read_fd, write_fd)) = appine_hal::pipe_nonblock()
                    && let Some(client) = self.clients.get(&client_id)
                {
                    let mut send_ev = WireEncoder::new(source_id, wl_data_source::EVT_SEND);
                    send_ev.string(mime).fd(HostFd::Pipe(write_fd));
                    client.send(send_ev);
                    effects.clipboard_reads.push(GuestClipboardRead {
                        read_fd,
                        generation,
                    });
                }
                Ok(())
            }
            wl_data_device::REQ_RELEASE => {
                let client = self.client_mut(client_id);
                Msg::new(dev_id, payload, &mut client.rx_fds).finish()?;
                client.data_devices.retain(|&id| id != dev_id);
                client.destroy_object(dev_id);
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(dev_id, "wl_data_device", opcode)),
        }
    }

    pub(super) fn handle_data_source(
        &mut self,
        client_id: u64,
        source_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        match opcode {
            wl_data_source::REQ_OFFER => {
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(source_id, payload, &mut client.rx_fds);
                let mime = msg.string()?;
                msg.finish()?;
                if let Some(src) = client.data_sources.get_mut(&source_id)
                    && mime.len() <= MAX_MIME_BYTES
                    && src.mime_types.len() < MAX_SOURCE_MIMES
                    && !src.mime_types.iter().any(|m| m == &mime)
                {
                    src.mime_types.push(mime);
                }
                Ok(())
            }
            wl_data_source::REQ_DESTROY => {
                {
                    let client = self.client_mut(client_id);
                    Msg::new(source_id, payload, &mut client.rx_fds).finish()?;
                    client.data_sources.remove(&source_id);
                    client.destroy_object(source_id);
                }
                if self.is_active_guest_selection(client_id, source_id) {
                    self.guest_clipboard_gen.fetch_add(1, Ordering::AcqRel);
                    self.selection = ClipboardSelection::None;
                    if let Some(focus) = self.keyboard_focus {
                        self.send_selection_to_client(focus.client_id);
                    }
                }
                Ok(())
            }
            wl_data_source::REQ_SET_ACTIONS => {
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(source_id, payload, &mut client.rx_fds);
                let _actions = msg.u32()?;
                msg.finish()?;
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(
                source_id,
                "wl_data_source",
                opcode,
            )),
        }
    }

    pub(super) fn handle_data_offer(
        &mut self,
        client_id: u64,
        offer_id: u32,
        opcode: u16,
        payload: &[u8],
        effects: &mut CompositorEffects,
    ) -> ProtoResult {
        match opcode {
            wl_data_offer::REQ_ACCEPT => {
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(offer_id, payload, &mut client.rx_fds);
                let (_serial, _mime) = (msg.u32()?, msg.opt_string()?);
                msg.finish()?;
                Ok(())
            }
            wl_data_offer::REQ_RECEIVE => {
                let (mime, raw_fd, offer) = {
                    let client = self.client_mut(client_id);
                    let mut msg = Msg::new(offer_id, payload, &mut client.rx_fds);
                    let mime = msg.string()?;
                    let fd = msg.fd()?;
                    msg.finish()?;
                    let offer = client
                        .data_offers
                        .get(&offer_id)
                        .map(|o| (o.origin.clone(), o.mime_types.clone()));
                    (mime, unwrap_host_fd(fd), offer)
                };

                let (Some((origin, mime_types)), Some(raw_fd)) = (offer, raw_fd) else {
                    return Ok(());
                };

                match origin {
                    OfferOrigin::Host { epoch, text } => {
                        if epoch == self.host_clipboard_epoch
                            && (is_text_mime(&mime) || mime_types.iter().any(|m| m == &mime))
                        {
                            effects.clipboard_writes.push(HostClipboardWrite {
                                write_fd: raw_fd,
                                data: text,
                            });
                        }
                        // Otherwise `raw_fd` drops immediately, delivering clean EOF to the client.
                    }
                    OfferOrigin::Guest {
                        client_id: src_cid,
                        source_id: src_sid,
                    } => {
                        if mime.len() <= MAX_MIME_BYTES
                            && self.is_active_guest_selection(src_cid, src_sid)
                            && let Some(src_client) = self.clients.get(&src_cid)
                            && src_client.data_sources.contains_key(&src_sid)
                        {
                            let mut send_ev = WireEncoder::new(src_sid, wl_data_source::EVT_SEND);
                            send_ev.string(&mime).fd(HostFd::Pipe(raw_fd));
                            src_client.send(send_ev);
                        }
                    }
                }
                Ok(())
            }
            wl_data_offer::REQ_DESTROY => {
                let client = self.client_mut(client_id);
                Msg::new(offer_id, payload, &mut client.rx_fds).finish()?;
                client.data_offers.remove(&offer_id);
                client.destroy_object(offer_id);
                Ok(())
            }
            wl_data_offer::REQ_FINISH => {
                let client = self.client_mut(client_id);
                Msg::new(offer_id, payload, &mut client.rx_fds).finish()?;
                Ok(())
            }
            wl_data_offer::REQ_SET_ACTIONS => {
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(offer_id, payload, &mut client.rx_fds);
                let (_dnd_actions, _preferred) = (msg.u32()?, msg.u32()?);
                msg.finish()?;
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(
                offer_id,
                "wl_data_offer",
                opcode,
            )),
        }
    }

    /// Updates or clears the host (Android) clipboard selection offer.
    ///
    /// - `Some(text)` replaces any active selection and offers UTF-8 text to the currently
    ///   keyboard-focused client (bounded to [`MAX_CLIPBOARD_BYTES`]).
    /// - `None` revokes any active host clipboard offer (e.g., on `onPause()` or `Privacy.locked`)
    ///   without disturbing an unrelated guest-to-guest selection.
    pub(crate) fn set_host_clipboard(&mut self, text: Option<String>) {
        match text {
            Some(s) => {
                let bounded = &s[..floor_char_boundary(&s, MAX_CLIPBOARD_BYTES)];
                if let ClipboardSelection::Host { text: existing, .. } = &self.selection
                    && existing.as_ref() == bounded.as_bytes()
                {
                    // Identical host clipboard text is already offered; avoid bumping the epoch
                    // and invalidating an in-flight wl_data_offer.receive() from the client.
                    return;
                }
                self.host_clipboard_epoch = self.host_clipboard_epoch.wrapping_add(1);
                self.cancel_guest_selection(None);
                self.guest_clipboard_gen.fetch_add(1, Ordering::AcqRel);
                self.selection = ClipboardSelection::Host {
                    epoch: self.host_clipboard_epoch,
                    text: Arc::from(bounded.as_bytes()),
                };
                if let Some(focus) = self.keyboard_focus {
                    self.send_selection_to_client(focus.client_id);
                }
            }
            None => {
                self.host_clipboard_epoch = self.host_clipboard_epoch.wrapping_add(1);
                if matches!(self.selection, ClipboardSelection::Host { .. }) {
                    self.selection = ClipboardSelection::None;
                    if let Some(focus) = self.keyboard_focus {
                        self.send_selection_to_client(focus.client_id);
                    }
                }
            }
        }
    }

    /// Advertises the current clipboard selection to every `wl_data_device` owned by `client_id`.
    pub(super) fn send_selection_to_client(&mut self, client_id: u64) {
        let devices = match self.clients.get(&client_id) {
            Some(c) if !c.data_devices.is_empty() => c.data_devices.clone(),
            _ => return,
        };
        for dev_id in devices {
            self.send_selection_to_device(client_id, dev_id);
        }
    }

    fn send_selection_to_device(&mut self, client_id: u64, dev_id: u32) {
        let offer_spec: Option<(OfferOrigin, Vec<String>)> = match &self.selection {
            ClipboardSelection::None => None,
            ClipboardSelection::Host { epoch, text } => Some((
                OfferOrigin::Host {
                    epoch: *epoch,
                    text: Arc::clone(text),
                },
                TEXT_MIME_TYPES.iter().map(|&m| m.to_owned()).collect(),
            )),
            ClipboardSelection::Guest {
                client_id: src_cid,
                source_id: src_sid,
                mime_types,
            } => Some((
                OfferOrigin::Guest {
                    client_id: *src_cid,
                    source_id: *src_sid,
                },
                mime_types.clone(),
            )),
        };

        let Some(client) = self.clients.get_mut(&client_id) else {
            return;
        };
        if !client.data_devices.contains(&dev_id) {
            return;
        }

        let Some((origin, mime_types)) = offer_spec else {
            let mut sel = WireEncoder::new(dev_id, wl_data_device::EVT_SELECTION);
            sel.u32(0);
            client.send(sel);
            return;
        };

        let offer_id = client.alloc_server_object(ObjectKind::DataOffer);
        client.data_offers.insert(
            offer_id,
            DataOfferState {
                origin,
                mime_types: mime_types.clone(),
            },
        );

        let mut new_offer = WireEncoder::new(dev_id, wl_data_device::EVT_DATA_OFFER);
        new_offer.u32(offer_id);
        client.send(new_offer);

        for mime in &mime_types {
            let mut m = WireEncoder::new(offer_id, wl_data_offer::EVT_OFFER);
            m.string(mime);
            client.send(m);
        }

        let mut sel = WireEncoder::new(dev_id, wl_data_device::EVT_SELECTION);
        sel.u32(offer_id);
        client.send(sel);
    }

    fn is_active_guest_selection(&self, client_id: u64, source_id: u32) -> bool {
        matches!(
            self.selection,
            ClipboardSelection::Guest {
                client_id: cid,
                source_id: sid,
                ..
            } if cid == client_id && sid == source_id
        )
    }

    /// Cancels an active guest `wl_data_source` selection unless it matches `keep`.
    fn cancel_guest_selection(&self, keep: Option<(u64, u32)>) {
        if let ClipboardSelection::Guest {
            client_id,
            source_id,
            ..
        } = &self.selection
            && keep != Some((*client_id, *source_id))
            && let Some(client) = self.clients.get(client_id)
            && client.data_sources.contains_key(source_id)
        {
            client.send(WireEncoder::new(*source_id, wl_data_source::EVT_CANCELLED));
        }
    }

    /// Cleans up guest clipboard selection if `client_id` owned it on disconnect.
    pub(super) fn on_client_disconnected_clipboard(&mut self, client_id: u64) -> bool {
        if matches!(
            self.selection,
            ClipboardSelection::Guest { client_id: cid, .. } if cid == client_id
        ) {
            self.guest_clipboard_gen.fetch_add(1, Ordering::AcqRel);
            self.selection = ClipboardSelection::None;
            true
        } else {
            false
        }
    }
}
