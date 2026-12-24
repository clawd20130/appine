//! `zwp_linux_dmabuf_v1`, `zwp_linux_buffer_params_v1` and `zwp_linux_dmabuf_feedback_v1`:
//! the requests of a client that bound [`crate::protocol::DMABUF_GLOBAL`], which only a
//! compositor with a dma-buf platform advertises.

use std::sync::Arc;

use appine_kernel::display::HostFd;
use appine_kernel::dmabuf::DmaBuf;

use crate::dmabuf::{
    DRM_FORMAT_MOD_INVALID, DRM_FORMAT_MOD_LINEAR, DmaBufBuffer, FORMATS, MAIN_DEVICE,
    format_table_memfd,
};
use crate::protocol::{
    WL_DISPLAY_ID, wl_display, zwp_linux_buffer_params_v1 as params,
    zwp_linux_dmabuf_feedback_v1 as feedback, zwp_linux_dmabuf_v1 as dmabuf,
};
use crate::shm::{BufferReleaseToken, SurfaceBuffer};
use crate::wire::WireEncoder;

use super::{ClientState, CompositorState, Msg, ObjectKind, ProtoError, ProtoResult};

/// Plane 0 of a params object: the only plane any offered format has.
pub(super) struct Plane {
    /// `None` when the fd was not a guest dma-buf: the buffer then fails to import.
    dmabuf: Option<Arc<DmaBuf>>,
    offset: u32,
    stride: u32,
    modifier: u64,
}

#[derive(Default)]
pub(super) struct DmabufParamsState {
    plane: Option<Plane>,
    used: bool,
}

/// What `create` or `create_immed` asked for.
struct CreateArgs {
    width: i32,
    height: i32,
    format: u32,
    flags: u32,
}

impl ClientState {
    /// The deprecated per-format events of a bind before version 4: `format` for all versions
    /// before 4 (`deprecated-since="4"`), plus `modifier` from version 3.
    pub(super) fn send_dmabuf_formats(&self, id: u32, version: u32) {
        if version >= dmabuf::FEEDBACK_SINCE_VERSION {
            return;
        }
        for format in FORMATS {
            let mut ev = WireEncoder::new(id, dmabuf::EVT_FORMAT);
            ev.u32(format);
            self.send(ev);
            if version >= dmabuf::MODIFIER_SINCE_VERSION {
                let mut ev = WireEncoder::new(id, dmabuf::EVT_MODIFIER);
                ev.u32(format)
                    .u32((DRM_FORMAT_MOD_LINEAR >> 32) as u32)
                    .u32(DRM_FORMAT_MOD_LINEAR as u32);
                self.send(ev);
            }
        }
    }

    /// The whole default feedback, which every surface shares: the table, renderD128, one
    /// tranche of all formats, `done`.
    fn send_dmabuf_feedback(&self, id: u32) -> ProtoResult {
        let (table, size) = format_table_memfd().map_err(|e| {
            ProtoError::new(
                WL_DISPLAY_ID,
                wl_display::ERR_NO_MEMORY,
                format!("dma-buf format table: errno {}", e.0),
            )
        })?;
        let device = MAIN_DEVICE.to_ne_bytes();
        let mut ev = WireEncoder::new(id, feedback::EVT_FORMAT_TABLE);
        ev.fd(HostFd::Memfd(table)).u32(size);
        self.send(ev);
        let mut ev = WireEncoder::new(id, feedback::EVT_MAIN_DEVICE);
        ev.array(&device);
        self.send(ev);
        let mut ev = WireEncoder::new(id, feedback::EVT_TRANCHE_TARGET_DEVICE);
        ev.array(&device);
        self.send(ev);
        let mut ev = WireEncoder::new(id, feedback::EVT_TRANCHE_FLAGS);
        ev.u32(0);
        self.send(ev);
        let indices: Vec<u8> = (0..FORMATS.len() as u16)
            .flat_map(u16::to_ne_bytes)
            .collect();
        let mut ev = WireEncoder::new(id, feedback::EVT_TRANCHE_FORMATS);
        ev.array(&indices);
        self.send(ev);
        self.send(WireEncoder::new(id, feedback::EVT_TRANCHE_DONE));
        self.send(WireEncoder::new(id, feedback::EVT_DONE));
        Ok(())
    }
}

impl CompositorState {
    pub(super) fn handle_linux_dmabuf(
        &mut self,
        client_id: u64,
        object_id: u32,
        version: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        let client = self.client_mut(client_id);
        let mut msg = Msg::new(object_id, payload, &mut client.rx_fds);
        match opcode {
            dmabuf::REQ_DESTROY => {
                msg.finish()?;
                client.destroy_object(object_id);
                Ok(())
            }
            dmabuf::REQ_CREATE_PARAMS => {
                let id = msg.new_id()?;
                msg.finish()?;
                if client.alloc_object(id, ObjectKind::DmabufParams { version }) {
                    client
                        .dmabuf_params
                        .insert(id, DmabufParamsState::default());
                }
                Ok(())
            }
            dmabuf::REQ_GET_DEFAULT_FEEDBACK | dmabuf::REQ_GET_SURFACE_FEEDBACK
                if version >= dmabuf::FEEDBACK_SINCE_VERSION =>
            {
                let id = msg.new_id()?;
                if opcode == dmabuf::REQ_GET_SURFACE_FEEDBACK {
                    let surface = msg.object()?;
                    if !client.surfaces.contains_key(&surface) {
                        return Err(ProtoError::invalid_object("wl_surface", surface));
                    }
                }
                msg.finish()?;
                if client.alloc_object(id, ObjectKind::DmabufFeedback) {
                    client.send_dmabuf_feedback(id)?;
                }
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(
                object_id,
                "zwp_linux_dmabuf_v1",
                opcode,
            )),
        }
    }

    pub(super) fn handle_dmabuf_feedback(
        &mut self,
        client_id: u64,
        object_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        if opcode != feedback::REQ_DESTROY {
            return Err(ProtoError::unknown_opcode(
                object_id,
                "zwp_linux_dmabuf_feedback_v1",
                opcode,
            ));
        }
        let client = self.client_mut(client_id);
        Msg::new(object_id, payload, &mut client.rx_fds).finish()?;
        client.destroy_object(object_id);
        Ok(())
    }

    pub(super) fn handle_dmabuf_params(
        &mut self,
        client_id: u64,
        object_id: u32,
        version: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        let client = self.client_mut(client_id);
        let mut msg = Msg::new(object_id, payload, &mut client.rx_fds);
        match opcode {
            params::REQ_DESTROY => {
                msg.finish()?;
                client.dmabuf_params.remove(&object_id);
                client.destroy_object(object_id);
                Ok(())
            }
            params::REQ_ADD => {
                let fd = msg.fd()?;
                let (plane_idx, offset, stride, mod_hi, mod_lo) =
                    (msg.u32()?, msg.u32()?, msg.u32()?, msg.u32()?, msg.u32()?);
                msg.finish()?;
                let state = params_state(client, object_id)?;
                if state.used {
                    return Err(already_used(object_id));
                }
                // Every offered format has one plane.
                if plane_idx != 0 {
                    return Err(ProtoError::new(
                        object_id,
                        params::ERR_PLANE_IDX,
                        format!("plane index {plane_idx} out of bounds"),
                    ));
                }
                if state.plane.is_some() {
                    return Err(ProtoError::new(
                        object_id,
                        params::ERR_PLANE_SET,
                        "plane 0 already set",
                    ));
                }
                state.plane = Some(Plane {
                    dmabuf: match fd {
                        HostFd::DmaBuf(d) => Some(d),
                        _ => None,
                    },
                    offset,
                    stride,
                    modifier: u64::from(mod_hi) << 32 | u64::from(mod_lo),
                });
                Ok(())
            }
            params::REQ_CREATE | params::REQ_CREATE_IMMED
                if opcode == params::REQ_CREATE
                    || version >= dmabuf::CREATE_IMMED_SINCE_VERSION =>
            {
                let immed = opcode == params::REQ_CREATE_IMMED;
                let buffer_id = if immed { Some(msg.new_id()?) } else { None };
                let args = CreateArgs {
                    width: msg.i32()?,
                    height: msg.i32()?,
                    format: msg.u32()?,
                    flags: msg.u32()?,
                };
                msg.finish()?;
                let platform = self.dmabuf.clone();
                let client = self.client_mut(client_id);
                let state = params_state(client, object_id)?;
                if state.used {
                    return Err(already_used(object_id));
                }
                state.used = true;
                let plane = state.plane.take();
                let dmabuf = check_create(object_id, version, plane, &args)?;
                let accepted = dmabuf.filter(|(d, stride)| {
                    args.flags == 0
                        && platform.as_ref().is_some_and(|p| {
                            p.accepts(d, args.format, args.width, args.height, *stride)
                        })
                });
                let id = match buffer_id {
                    Some(id) => {
                        if !client.alloc_object(id, ObjectKind::Buffer) {
                            return Ok(());
                        }
                        id
                    }
                    None if accepted.is_some() => client.alloc_server_object(ObjectKind::Buffer),
                    None => 0,
                };
                let Some((d, stride)) = accepted else {
                    // An invalid wl_buffer after create_immed: it has no backing, so attaching
                    // it is an unknown wl_buffer.
                    client.send(WireEncoder::new(object_id, params::EVT_FAILED));
                    return Ok(());
                };
                let token = BufferReleaseToken::new(client_id, id);
                let buffer =
                    DmaBufBuffer::new(d, args.format, args.width, args.height, stride, token);
                client
                    .buffers
                    .insert(id, SurfaceBuffer::DmaBuf(Arc::new(buffer)));
                if !immed {
                    let mut ev = WireEncoder::new(object_id, params::EVT_CREATED);
                    ev.u32(id);
                    client.send(ev);
                }
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(
                object_id,
                "zwp_linux_buffer_params_v1",
                opcode,
            )),
        }
    }
}

fn params_state(client: &mut ClientState, id: u32) -> ProtoResult<&mut DmabufParamsState> {
    client
        .dmabuf_params
        .get_mut(&id)
        .ok_or_else(|| ProtoError::invalid_object("zwp_linux_buffer_params_v1", id))
}

fn already_used(id: u32) -> ProtoError {
    ProtoError::new(
        id,
        params::ERR_ALREADY_USED,
        "zwp_linux_buffer_params_v1 already used",
    )
}

/// The protocol errors of `create`, in the spec's order. Returns the dma-buf and stride to
/// import, or `None` when plane 0's fd was no guest dma-buf (the import then fails).
fn check_create(
    id: u32,
    version: u32,
    plane: Option<Plane>,
    args: &CreateArgs,
) -> ProtoResult<Option<(Arc<DmaBuf>, u32)>> {
    let Some(plane) = plane else {
        return Err(ProtoError::new(
            id,
            params::ERR_INCOMPLETE,
            "no plane 0 added",
        ));
    };
    // Before version 4 a client may leave the modifier implicit.
    let implicit =
        version < dmabuf::FEEDBACK_SINCE_VERSION && plane.modifier == DRM_FORMAT_MOD_INVALID;
    if !FORMATS.contains(&args.format) || (plane.modifier != DRM_FORMAT_MOD_LINEAR && !implicit) {
        return Err(ProtoError::new(
            id,
            params::ERR_INVALID_FORMAT,
            format!(
                "format 0x{:08x} modifier 0x{:016x} not advertised",
                args.format, plane.modifier
            ),
        ));
    }
    if args.width <= 0 || args.height <= 0 {
        return Err(ProtoError::new(
            id,
            params::ERR_INVALID_DIMENSIONS,
            format!("invalid size {}x{}", args.width, args.height),
        ));
    }
    let Some(dmabuf) = plane.dmabuf else {
        return Ok(None);
    };
    let row = u64::from(args.width as u32) * 4;
    let fits = u64::from(plane.stride) >= row
        && u64::from(plane.stride) * u64::from(args.height as u32) <= dmabuf.size();
    if plane.offset != 0 || !fits {
        return Err(ProtoError::new(
            id,
            params::ERR_OUT_OF_BOUNDS,
            format!(
                "offset {} stride {} for {}x{} does not fit {} bytes",
                plane.offset,
                plane.stride,
                args.width,
                args.height,
                dmabuf.size()
            ),
        ));
    }
    Ok(Some((dmabuf, plane.stride)))
}
