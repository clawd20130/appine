//! Core Wayland protocol handlers (`wl_display`, `wl_registry`, `wl_compositor`, `wl_surface`,
//! `wl_region`, `wl_subcompositor`/`wl_subsurface`, `wl_shm`/`wl_shm_pool`/`wl_buffer`,
//! `wl_output`, `wp_viewporter`/`wp_viewport`, `wp_fractional_scale_*`,
//! `wp_single_pixel_buffer_manager_v1`, `wp_presentation`).

use std::sync::{Arc, RwLock};

use appine_kernel::display::HostFd;

use crate::protocol::{
    DMABUF_GLOBAL, GLOBALS, GlobalName, WL_DISPLAY_ID, wl_buffer, wl_callback, wl_compositor,
    wl_display, wl_output, wl_region, wl_registry, wl_seat, wl_shm, wl_shm_pool, wl_subcompositor,
    wl_subsurface, wl_surface, wp_fractional_scale_manager_v1, wp_fractional_scale_v1,
    wp_presentation, wp_single_pixel_buffer_manager_v1, wp_viewport, wp_viewporter, xdg_surface,
};
use crate::scene::{FRect, PresentTime, Rect};
use crate::shm::{
    BufferReleaseToken, ShmBuffer, ShmError, ShmPool, SinglePixelBuffer, SurfaceBuffer,
};
use crate::wire::{Fixed, WireEncoder};

use super::commit::{
    collapse_rects_to_bbox, push_bounded_damage, push_bounded_rect, subtract_rect,
};
use super::{
    CompositorEffects, CompositorState, Msg, ObjectKind, ProtoError, ProtoResult,
    SubsurfaceOrderOp, SurfaceKey, SurfaceRole, SurfaceState,
};

/// Maximum rectangles retained in a single `wl_region` to prevent exponential blowup under
/// repeated `wl_region.subtract` calls.
const MAX_REGION_RECTS: usize = 2048;

impl CompositorState {
    pub(super) fn handle_display(
        &mut self,
        client_id: u64,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        match opcode {
            wl_display::REQ_SYNC => {
                let serial = self.alloc_serial();
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(WL_DISPLAY_ID, payload, &mut client.rx_fds);
                let cb_id = msg.new_id()?;
                msg.finish()?;

                if client.alloc_object(cb_id, ObjectKind::Callback) {
                    let mut done = WireEncoder::new(cb_id, wl_callback::EVT_DONE);
                    done.u32(serial);
                    client.send(done);
                    client.destroy_object(cb_id);
                }
                Ok(())
            }
            wl_display::REQ_GET_REGISTRY => {
                let dmabuf = self.dmabuf.is_some();
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(WL_DISPLAY_ID, payload, &mut client.rx_fds);
                let reg_id = msg.new_id()?;
                msg.finish()?;

                if client.alloc_object(reg_id, ObjectKind::Registry) {
                    let extra = dmabuf.then_some(&DMABUF_GLOBAL);
                    for g in GLOBALS.iter().chain(extra) {
                        let mut ev = WireEncoder::new(reg_id, wl_registry::EVT_GLOBAL);
                        ev.u32(g.name as u32).string(g.interface).u32(g.version);
                        client.send(ev);
                    }
                }
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(
                WL_DISPLAY_ID,
                "wl_display",
                opcode,
            )),
        }
    }

    pub(super) fn handle_registry(
        &mut self,
        client_id: u64,
        object_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        if opcode != wl_registry::REQ_BIND {
            return Err(ProtoError::unknown_opcode(object_id, "wl_registry", opcode));
        }
        let output_cfg = self.output;
        let extra = self.dmabuf.is_some().then_some(&DMABUF_GLOBAL);
        let client = self.client_mut(client_id);
        let mut msg = Msg::new(object_id, payload, &mut client.rx_fds);
        let (name, interface, version, new_id) =
            (msg.u32()?, msg.string()?, msg.u32()?, msg.new_id()?);
        msg.finish()?;

        let Some(def) = GLOBALS.iter().chain(extra).find(|g| g.name as u32 == name) else {
            return Err(ProtoError::new(
                WL_DISPLAY_ID,
                wl_display::ERR_INVALID_OBJECT,
                format!("unknown global name {name}"),
            ));
        };
        if def.interface != interface || version == 0 || version > def.version {
            return Err(ProtoError::new(
                WL_DISPLAY_ID,
                wl_display::ERR_INVALID_OBJECT,
                format!(
                    "invalid bind for global {name}: got {interface} v{version}, expected {} <= v{}",
                    def.interface, def.version
                ),
            ));
        }

        let kind = match def.name {
            GlobalName::Compositor => ObjectKind::Compositor { version },
            GlobalName::Subcompositor => ObjectKind::Subcompositor,
            GlobalName::Shm => ObjectKind::Shm,
            GlobalName::Output => ObjectKind::Output { version },
            GlobalName::Seat => ObjectKind::Seat { version },
            GlobalName::XdgWmBase => ObjectKind::XdgWmBase { version },
            GlobalName::DecorationManager => ObjectKind::DecorationManager,
            GlobalName::Viewporter => ObjectKind::Viewporter,
            GlobalName::FractionalScaleManager => ObjectKind::FractionalScaleManager,
            GlobalName::DataDeviceManager => ObjectKind::DataDeviceManager,
            GlobalName::TextInputManagerV3 => ObjectKind::TextInputManagerV3,
            GlobalName::SinglePixelBufferManager => ObjectKind::SinglePixelBufferManager,
            GlobalName::Presentation => ObjectKind::Presentation,
            GlobalName::PointerConstraints => ObjectKind::PointerConstraints,
            GlobalName::RelativePointerManager => ObjectKind::RelativePointerManager,
            GlobalName::LinuxDmabuf => ObjectKind::LinuxDmabuf { version },
        };
        if !client.alloc_object(new_id, kind) {
            return Ok(());
        }

        match def.name {
            GlobalName::Shm => {
                for fmt in [wl_shm::FORMAT_ARGB8888, wl_shm::FORMAT_XRGB8888] {
                    let mut ev = WireEncoder::new(new_id, wl_shm::EVT_FORMAT);
                    ev.u32(fmt);
                    client.send(ev);
                }
            }
            GlobalName::Output => {
                client.outputs.push((new_id, version));
                client.send_output_info(new_id, version, output_cfg);
            }
            GlobalName::Presentation => {
                let mut ev = WireEncoder::new(new_id, wp_presentation::EVT_CLOCK_ID);
                ev.u32(PresentTime::CLOCK_ID);
                client.send(ev);
            }
            GlobalName::Seat => {
                let mut caps = WireEncoder::new(new_id, wl_seat::EVT_CAPABILITIES);
                caps.u32(wl_seat::CAP_POINTER | wl_seat::CAP_KEYBOARD | wl_seat::CAP_TOUCH);
                client.send(caps);
                if version >= 2 {
                    let mut name_ev = WireEncoder::new(new_id, wl_seat::EVT_NAME);
                    name_ev.string("seat0");
                    client.send(name_ev);
                }
            }
            GlobalName::LinuxDmabuf => client.send_dmabuf_formats(new_id, version),
            _ => {}
        }
        Ok(())
    }

    pub(super) fn handle_compositor(
        &mut self,
        client_id: u64,
        object_id: u32,
        version: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        match opcode {
            wl_compositor::REQ_CREATE_SURFACE => {
                let uid = self.alloc_surface_uid();
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(object_id, payload, &mut client.rx_fds);
                let id = msg.new_id()?;
                msg.finish()?;
                if client.alloc_object(id, ObjectKind::Surface { version }) {
                    client.surfaces.insert(id, SurfaceState::new(uid));
                }
                Ok(())
            }
            wl_compositor::REQ_CREATE_REGION => {
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(object_id, payload, &mut client.rx_fds);
                let id = msg.new_id()?;
                msg.finish()?;
                if client.alloc_object(id, ObjectKind::Region) {
                    client.regions.insert(id, Vec::new());
                }
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(
                object_id,
                "wl_compositor",
                opcode,
            )),
        }
    }

    pub(super) fn handle_surface(
        &mut self,
        client_id: u64,
        surface_id: u32,
        version: u32,
        opcode: u16,
        payload: &[u8],
        effects: &mut CompositorEffects,
    ) -> ProtoResult {
        match opcode {
            wl_surface::REQ_DESTROY => {
                let client = self.client_mut(client_id);
                Msg::new(surface_id, payload, &mut client.rx_fds).finish()?;

                if let Some(surf) = client.surfaces.remove(&surface_id) {
                    if let Some(buf) = &surf.committed.buffer {
                        client.emit_superseded_release(buf.release_token());
                    }
                    if let Some(Some(buf)) = &surf.pending.buffer {
                        client.emit_buffer_release(buf.release_token());
                    }
                    if let Some(Some(buf)) = &surf.cached.buffer {
                        client.emit_buffer_release(buf.release_token());
                    }
                    // Content updates of a destroyed surface are never shown.
                    let feedbacks = (surf.committed.presentation_feedbacks.iter())
                        .map(|fb| fb.id)
                        .chain(surf.cached.presentation_feedbacks.iter().copied())
                        .chain(surf.pending.presentation_feedbacks.iter().copied());
                    for fb_id in feedbacks {
                        client.send_presentation_feedback(fb_id, None);
                    }
                    if let SurfaceRole::Subsurface {
                        parent_surface_id, ..
                    } = surf.role
                    {
                        client.remove_subsurface_from_parent(parent_surface_id, surface_id);
                    }
                }
                client.destroy_object(surface_id);

                let skey = SurfaceKey {
                    client_id,
                    surface_id,
                };
                if self
                    .cursor
                    .is_some_and(|c| c.client_id == client_id && c.surface_id == surface_id)
                {
                    self.cursor = None;
                    effects.request_frame = true;
                }
                if self.pointer_focus == Some(skey) {
                    self.pointer_focus = None;
                }
                self.drop_surface_pointer_constraints(client_id, surface_id);
                let had_kb_focus = self.keyboard_focus == Some(skey);
                self.touch_points.retain(|_, v| *v != skey);
                let prev = self.window_stack.len();
                self.window_stack
                    .retain(|w| !(w.client_id == client_id && w.surface_id == surface_id));
                let stack_changed = self.window_stack.len() != prev;
                if stack_changed || had_kb_focus {
                    self.reconcile_focus(effects);
                }
                if stack_changed {
                    self.record_windows_change(effects);
                    effects.request_frame = true;
                }
                Ok(())
            }
            wl_surface::REQ_ATTACH => {
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(surface_id, payload, &mut client.rx_fds);
                let (buf_id, x, y) = (msg.object()?, msg.i32()?, msg.i32()?);
                msg.finish()?;

                if version >= 5 && (x != 0 || y != 0) {
                    return Err(ProtoError::new(
                        surface_id,
                        wl_surface::ERR_INVALID_OFFSET,
                        "wl_surface.attach requires x=0, y=0 in version >= 5",
                    ));
                }
                let buf =
                    if buf_id == 0 {
                        None
                    } else {
                        if let Some((&xdg_id, _)) = client.xdg_surfaces.iter().find(|(_, xs)| {
                            xs.surface_id == surface_id && !xs.initial_configure_sent
                        }) {
                            return Err(ProtoError::new(
                                xdg_id,
                                xdg_surface::ERR_UNCONFIGURED_BUFFER,
                                "attached buffer to unconfigured xdg_surface",
                            ));
                        }
                        let b = client
                            .buffers
                            .get(&buf_id)
                            .ok_or_else(|| ProtoError::invalid_object("wl_buffer", buf_id))?;
                        Some(b.clone_for_attach())
                    };
                let replaced = client.surfaces.get_mut(&surface_id).and_then(|surf| {
                    let prev = surf.pending.buffer.replace(buf);
                    if version < 5 {
                        surf.pending.offset = (x, y);
                    }
                    prev.flatten()
                });
                if let Some(old_buf) = replaced {
                    client.emit_buffer_release(old_buf.release_token());
                }
                Ok(())
            }
            wl_surface::REQ_DAMAGE | wl_surface::REQ_DAMAGE_BUFFER => {
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(surface_id, payload, &mut client.rx_fds);
                let (x, y, w, h) = (msg.i32()?, msg.i32()?, msg.i32()?, msg.i32()?);
                msg.finish()?;
                if w > 0
                    && h > 0
                    && let Some(surf) = client.surfaces.get_mut(&surface_id)
                {
                    let target = if opcode == wl_surface::REQ_DAMAGE {
                        &mut surf.pending.damage_surface
                    } else {
                        &mut surf.pending.damage_buffer
                    };
                    push_bounded_damage(target, Rect::new(x, y, w, h));
                }
                Ok(())
            }
            wl_surface::REQ_FRAME => {
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(surface_id, payload, &mut client.rx_fds);
                let cb_id = msg.new_id()?;
                msg.finish()?;
                if client.alloc_object(cb_id, ObjectKind::Callback)
                    && let Some(surf) = client.surfaces.get_mut(&surface_id)
                {
                    surf.pending.frame_callbacks.push(cb_id);
                }
                Ok(())
            }
            wl_surface::REQ_SET_OPAQUE_REGION | wl_surface::REQ_SET_INPUT_REGION => {
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(surface_id, payload, &mut client.rx_fds);
                let reg_id = msg.object()?;
                msg.finish()?;
                let region = if reg_id == 0 {
                    None
                } else {
                    Some(
                        client
                            .regions
                            .get(&reg_id)
                            .cloned()
                            .ok_or_else(|| ProtoError::invalid_object("wl_region", reg_id))?,
                    )
                };
                if let Some(surf) = client.surfaces.get_mut(&surface_id) {
                    if opcode == wl_surface::REQ_SET_OPAQUE_REGION {
                        surf.pending.opaque_region = Some(region);
                    } else {
                        surf.pending.input_region = Some(region);
                    }
                }
                Ok(())
            }
            wl_surface::REQ_SET_BUFFER_TRANSFORM => {
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(surface_id, payload, &mut client.rx_fds);
                let transform = msg.i32()?;
                msg.finish()?;
                if !(0..=7).contains(&transform) {
                    return Err(ProtoError::new(
                        surface_id,
                        wl_surface::ERR_INVALID_TRANSFORM,
                        format!("invalid buffer transform {transform}"),
                    ));
                }
                if let Some(surf) = client.surfaces.get_mut(&surface_id) {
                    surf.pending.buffer_transform = Some(transform);
                }
                Ok(())
            }
            wl_surface::REQ_SET_BUFFER_SCALE => {
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(surface_id, payload, &mut client.rx_fds);
                let scale = msg.i32()?;
                msg.finish()?;
                if scale <= 0 {
                    return Err(ProtoError::new(
                        surface_id,
                        wl_surface::ERR_INVALID_SCALE,
                        format!("invalid buffer scale {scale}"),
                    ));
                }
                if let Some(surf) = client.surfaces.get_mut(&surface_id) {
                    surf.pending.buffer_scale = Some(scale);
                }
                Ok(())
            }
            wl_surface::REQ_OFFSET => {
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(surface_id, payload, &mut client.rx_fds);
                let (x, y) = (msg.i32()?, msg.i32()?);
                msg.finish()?;
                if let Some(surf) = client.surfaces.get_mut(&surface_id) {
                    surf.pending.offset = (x, y);
                }
                Ok(())
            }
            wl_surface::REQ_COMMIT => {
                let client = self.client_mut(client_id);
                Msg::new(surface_id, payload, &mut client.rx_fds).finish()?;
                self.commit_surface(client_id, surface_id, effects)?;
                self.commit_pointer_constraints(client_id, surface_id);
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(surface_id, "wl_surface", opcode)),
        }
    }

    pub(super) fn handle_region(
        &mut self,
        client_id: u64,
        region_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        let client = self.client_mut(client_id);
        let mut msg = Msg::new(region_id, payload, &mut client.rx_fds);
        match opcode {
            wl_region::REQ_DESTROY => {
                msg.finish()?;
                client.regions.remove(&region_id);
                client.destroy_object(region_id);
                Ok(())
            }
            wl_region::REQ_ADD => {
                let (x, y, w, h) = (msg.i32()?, msg.i32()?, msg.i32()?, msg.i32()?);
                msg.finish()?;
                if w > 0
                    && h > 0
                    && let Some(rects) = client.regions.get_mut(&region_id)
                {
                    push_bounded_rect(rects, Rect::new(x, y, w, h), MAX_REGION_RECTS);
                }
                Ok(())
            }
            wl_region::REQ_SUBTRACT => {
                let (x, y, w, h) = (msg.i32()?, msg.i32()?, msg.i32()?, msg.i32()?);
                msg.finish()?;
                let sub = Rect::new(x, y, w, h);
                if !sub.is_empty()
                    && let Some(rects) = client.regions.get_mut(&region_id)
                {
                    let mut next = Vec::with_capacity(rects.len());
                    for r in rects.drain(..) {
                        subtract_rect(r, sub, &mut next);
                        if next.len() >= MAX_REGION_RECTS {
                            collapse_rects_to_bbox(&mut next);
                        }
                    }
                    *rects = next;
                }
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(region_id, "wl_region", opcode)),
        }
    }

    pub(super) fn handle_subcompositor(
        &mut self,
        client_id: u64,
        object_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        let client = self.client_mut(client_id);
        let mut msg = Msg::new(object_id, payload, &mut client.rx_fds);
        match opcode {
            wl_subcompositor::REQ_DESTROY => {
                msg.finish()?;
                client.destroy_object(object_id);
                Ok(())
            }
            wl_subcompositor::REQ_GET_SUBSURFACE => {
                let (sub_id, surface_id, parent_id) = (msg.new_id()?, msg.object()?, msg.object()?);
                msg.finish()?;

                if surface_id == parent_id
                    || !client.surfaces.contains_key(&surface_id)
                    || !client.surfaces.contains_key(&parent_id)
                {
                    return Err(ProtoError::new(
                        object_id,
                        wl_subcompositor::ERR_BAD_SURFACE,
                        "invalid subsurface or parent",
                    ));
                }
                if client.surfaces[&surface_id].role != SurfaceRole::None {
                    return Err(ProtoError::new(
                        object_id,
                        wl_subcompositor::ERR_BAD_SURFACE,
                        "surface already has a role",
                    ));
                }
                // Cycle check: ensure `surface_id` is not an ancestor of `parent_id`.
                let mut cur = parent_id;
                let max_hops = client.surfaces.len();
                for _ in 0..=max_hops {
                    let Some(s) = client.surfaces.get(&cur) else {
                        break;
                    };
                    if let SurfaceRole::Subsurface {
                        parent_surface_id, ..
                    } = s.role
                    {
                        if parent_surface_id == surface_id {
                            return Err(ProtoError::new(
                                object_id,
                                wl_subcompositor::ERR_BAD_SURFACE,
                                "subsurface hierarchy cycle",
                            ));
                        }
                        cur = parent_surface_id;
                    } else {
                        break;
                    }
                }

                if client.alloc_object(sub_id, ObjectKind::Subsurface { surface_id }) {
                    let s = client.surfaces.get_mut(&surface_id).unwrap();
                    s.role = SurfaceRole::Subsurface {
                        subsurface_id: sub_id,
                        parent_surface_id: parent_id,
                    };
                    s.subsurface_sync = true;
                    client
                        .surfaces
                        .get_mut(&parent_id)
                        .unwrap()
                        .subsurfaces_above
                        .push(surface_id);
                }
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(
                object_id,
                "wl_subcompositor",
                opcode,
            )),
        }
    }

    pub(super) fn handle_subsurface(
        &mut self,
        client_id: u64,
        sub_id: u32,
        surface_id: u32,
        opcode: u16,
        payload: &[u8],
        effects: &mut CompositorEffects,
    ) -> ProtoResult {
        match opcode {
            wl_subsurface::REQ_DESTROY => {
                let client = self.client_mut(client_id);
                Msg::new(sub_id, payload, &mut client.rx_fds).finish()?;
                if let Some(surf) = client.surfaces.get_mut(&surface_id)
                    && let SurfaceRole::Subsurface {
                        subsurface_id,
                        parent_surface_id,
                    } = surf.role
                    && subsurface_id == sub_id
                {
                    surf.role = SurfaceRole::None;
                    client.remove_subsurface_from_parent(parent_surface_id, surface_id);
                    effects.request_frame = true;
                }
                client.destroy_object(sub_id);
                Ok(())
            }
            wl_subsurface::REQ_SET_POSITION => {
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(sub_id, payload, &mut client.rx_fds);
                let (x, y) = (msg.i32()?, msg.i32()?);
                msg.finish()?;
                if let Some(surf) = client.surfaces.get_mut(&surface_id) {
                    surf.pending_subsurface_pos = Some((x, y));
                }
                Ok(())
            }
            wl_subsurface::REQ_PLACE_ABOVE | wl_subsurface::REQ_PLACE_BELOW => {
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(sub_id, payload, &mut client.rx_fds);
                let sibling_id = msg.object()?;
                msg.finish()?;

                let Some(parent_id) = client.surfaces.get(&surface_id).and_then(|s| match s.role {
                    SurfaceRole::Subsurface {
                        parent_surface_id, ..
                    } => Some(parent_surface_id),
                    _ => None,
                }) else {
                    return Ok(());
                };
                let valid_sibling = sibling_id == parent_id
                    || client.surfaces.get(&sibling_id).is_some_and(|s| {
                        matches!(
                            s.role,
                            SurfaceRole::Subsurface {
                                parent_surface_id,
                                ..
                            } if parent_surface_id == parent_id
                        )
                    });
                if !valid_sibling {
                    return Err(ProtoError::new(
                        sub_id,
                        wl_subsurface::ERR_BAD_SURFACE,
                        "sibling is neither parent nor sibling subsurface",
                    ));
                }
                if let Some(parent) = client.surfaces.get_mut(&parent_id) {
                    let op = if opcode == wl_subsurface::REQ_PLACE_ABOVE {
                        SubsurfaceOrderOp::PlaceAbove {
                            child: surface_id,
                            sibling: sibling_id,
                        }
                    } else {
                        SubsurfaceOrderOp::PlaceBelow {
                            child: surface_id,
                            sibling: sibling_id,
                        }
                    };
                    parent.pending.subsurface_order.push(op);
                }
                Ok(())
            }
            wl_subsurface::REQ_SET_SYNC => {
                let client = self.client_mut(client_id);
                Msg::new(sub_id, payload, &mut client.rx_fds).finish()?;
                if let Some(surf) = client.surfaces.get_mut(&surface_id) {
                    surf.subsurface_sync = true;
                }
                Ok(())
            }
            wl_subsurface::REQ_SET_DESYNC => {
                let client = self.client_mut(client_id);
                Msg::new(sub_id, payload, &mut client.rx_fds).finish()?;
                let was_sync = client.is_subsurface_effectively_sync(surface_id);
                if let Some(surf) = client.surfaces.get_mut(&surface_id) {
                    surf.subsurface_sync = false;
                }
                if was_sync && !client.is_subsurface_effectively_sync(surface_id) {
                    self.apply_cached_subsurface_tree(client_id, surface_id, effects)?;
                }
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(sub_id, "wl_subsurface", opcode)),
        }
    }

    pub(super) fn handle_shm(
        &mut self,
        client_id: u64,
        object_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        if opcode != wl_shm::REQ_CREATE_POOL {
            return Err(ProtoError::unknown_opcode(object_id, "wl_shm", opcode));
        }
        let client = self.client_mut(client_id);
        let mut msg = Msg::new(object_id, payload, &mut client.rx_fds);
        let (pool_id, host_fd, size) = (msg.new_id()?, msg.fd()?, msg.i32()?);
        msg.finish()?;

        let (fd, guard) = match host_fd {
            HostFd::Memfd(fd) => (fd, None),
            HostFd::PinnedMemfd(fd, guard) => (fd, Some(guard)),
            HostFd::Pipe(_) | HostFd::DmaBuf(_) => {
                return Err(ProtoError::new(
                    object_id,
                    wl_shm::ERR_INVALID_FD,
                    "wl_shm.create_pool requires a regular/memfd file descriptor",
                ));
            }
        };
        let pool = match ShmPool::new_with_guard(fd, size, guard) {
            Ok(p) => p,
            Err(ShmError::InvalidSize) => {
                return Err(ProtoError::new(
                    object_id,
                    wl_shm::ERR_INVALID_STRIDE,
                    "wl_shm.create_pool size must be > 0",
                ));
            }
            Err(err) => {
                return Err(ProtoError::new(
                    object_id,
                    wl_shm::ERR_INVALID_FD,
                    format!("wl_shm.create_pool failed: {err}"),
                ));
            }
        };

        if client.alloc_object(pool_id, ObjectKind::ShmPool) {
            client
                .shm_pools
                .insert(pool_id, Arc::new(RwLock::new(pool)));
        }
        Ok(())
    }

    pub(super) fn handle_shm_pool(
        &mut self,
        client_id: u64,
        pool_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        let client = self.client_mut(client_id);
        let mut msg = Msg::new(pool_id, payload, &mut client.rx_fds);
        match opcode {
            wl_shm_pool::REQ_CREATE_BUFFER => {
                let (buf_id, offset, width, height, stride, format) = (
                    msg.new_id()?,
                    msg.i32()?,
                    msg.i32()?,
                    msg.i32()?,
                    msg.i32()?,
                    msg.u32()?,
                );
                msg.finish()?;

                let pool = client
                    .shm_pools
                    .get(&pool_id)
                    .cloned()
                    .ok_or_else(|| ProtoError::invalid_object("wl_shm_pool", pool_id))?;
                let token = BufferReleaseToken::new(client_id, buf_id);
                let buf = match ShmBuffer::new(pool, offset, width, height, stride, format, token) {
                    Ok(b) => SurfaceBuffer::Shm(Arc::new(b)),
                    Err(ShmError::InvalidFormat(f)) => {
                        return Err(ProtoError::new(
                            pool_id,
                            wl_shm::ERR_INVALID_FORMAT,
                            format!("unsupported shm format {f}"),
                        ));
                    }
                    Err(err) => {
                        return Err(ProtoError::new(
                            pool_id,
                            wl_shm::ERR_INVALID_STRIDE,
                            format!("invalid shm buffer: {err}"),
                        ));
                    }
                };
                if client.alloc_object(buf_id, ObjectKind::Buffer) {
                    client.buffers.insert(buf_id, buf);
                }
                Ok(())
            }
            wl_shm_pool::REQ_DESTROY => {
                msg.finish()?;
                client.shm_pools.remove(&pool_id);
                client.destroy_object(pool_id);
                Ok(())
            }
            wl_shm_pool::REQ_RESIZE => {
                let new_size = msg.i32()?;
                msg.finish()?;

                let pool = client
                    .shm_pools
                    .get(&pool_id)
                    .ok_or_else(|| ProtoError::invalid_object("wl_shm_pool", pool_id))?;
                let mut guard = pool.write().unwrap_or_else(|e| e.into_inner());
                match guard.resize(new_size) {
                    Ok(()) => Ok(()),
                    Err(ShmError::InvalidSize) => Err(ProtoError::new(
                        pool_id,
                        wl_shm::ERR_INVALID_STRIDE,
                        "wl_shm_pool.resize cannot shrink",
                    )),
                    Err(err) => Err(ProtoError::new(
                        pool_id,
                        wl_shm::ERR_INVALID_FD,
                        format!("wl_shm_pool.resize failed: {err}"),
                    )),
                }
            }
            _ => Err(ProtoError::unknown_opcode(pool_id, "wl_shm_pool", opcode)),
        }
    }

    pub(super) fn handle_buffer(
        &mut self,
        client_id: u64,
        buf_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        if opcode != wl_buffer::REQ_DESTROY {
            return Err(ProtoError::unknown_opcode(buf_id, "wl_buffer", opcode));
        }
        let client = self.client_mut(client_id);
        Msg::new(buf_id, payload, &mut client.rx_fds).finish()?;
        // A committed `SurfaceBuffer` stays valid until replaced; removing from `client.buffers`
        // prevents new attaches and suppresses future `wl_buffer.release` on this destroyed ID.
        client.buffers.remove(&buf_id);
        client.destroy_object(buf_id);
        Ok(())
    }

    pub(super) fn handle_output(
        &mut self,
        client_id: u64,
        output_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        if opcode != wl_output::REQ_RELEASE {
            return Err(ProtoError::unknown_opcode(output_id, "wl_output", opcode));
        }
        let client = self.client_mut(client_id);
        Msg::new(output_id, payload, &mut client.rx_fds).finish()?;
        client.outputs.retain(|(id, _)| *id != output_id);
        for surf in client.surfaces.values_mut() {
            surf.entered_outputs.retain(|&id| id != output_id);
        }
        client.destroy_object(output_id);
        Ok(())
    }

    pub(super) fn handle_viewporter(
        &mut self,
        client_id: u64,
        vp_mgr_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        let client = self.client_mut(client_id);
        let mut msg = Msg::new(vp_mgr_id, payload, &mut client.rx_fds);
        match opcode {
            wp_viewporter::REQ_DESTROY => {
                msg.finish()?;
                client.destroy_object(vp_mgr_id);
                Ok(())
            }
            wp_viewporter::REQ_GET_VIEWPORT => {
                let (vp_id, surface_id) = (msg.new_id()?, msg.object()?);
                msg.finish()?;
                let surf = client
                    .surfaces
                    .get_mut(&surface_id)
                    .ok_or_else(|| ProtoError::invalid_object("wl_surface", surface_id))?;
                if surf.viewport_id.is_some() {
                    return Err(ProtoError::new(
                        vp_mgr_id,
                        wp_viewporter::ERR_VIEWPORT_EXISTS,
                        "surface already has a wp_viewport",
                    ));
                }
                surf.viewport_id = Some(vp_id);
                client.alloc_object(vp_id, ObjectKind::Viewport { surface_id });
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(
                vp_mgr_id,
                "wp_viewporter",
                opcode,
            )),
        }
    }

    pub(super) fn handle_viewport(
        &mut self,
        client_id: u64,
        vp_id: u32,
        surface_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        let client = self.client_mut(client_id);
        let mut msg = Msg::new(vp_id, payload, &mut client.rx_fds);
        match opcode {
            wp_viewport::REQ_DESTROY => {
                msg.finish()?;
                if let Some(surf) = client.surfaces.get_mut(&surface_id)
                    && surf.viewport_id == Some(vp_id)
                {
                    surf.viewport_id = None;
                    surf.pending.viewport_src = Some(None);
                    surf.pending.viewport_dst = Some(None);
                }
                client.destroy_object(vp_id);
                Ok(())
            }
            wp_viewport::REQ_SET_SOURCE => {
                let (x, y, w, h) = (msg.fixed()?, msg.fixed()?, msg.fixed()?, msg.fixed()?);
                msg.finish()?;
                let surf = client.surfaces.get_mut(&surface_id).ok_or_else(|| {
                    ProtoError::new(vp_id, wp_viewport::ERR_NO_SURFACE, "wl_surface destroyed")
                })?;
                let unset = Fixed::from_i32(-1);
                if x == unset && y == unset && w == unset && h == unset {
                    surf.pending.viewport_src = Some(None);
                } else if x.raw() >= 0 && y.raw() >= 0 && w.raw() > 0 && h.raw() > 0 {
                    surf.pending.viewport_src = Some(Some(FRect::new(
                        x.to_f64(),
                        y.to_f64(),
                        w.to_f64(),
                        h.to_f64(),
                    )));
                } else {
                    return Err(ProtoError::new(
                        vp_id,
                        wp_viewport::ERR_BAD_VALUE,
                        "invalid wp_viewport.set_source rectangle",
                    ));
                }
                Ok(())
            }
            wp_viewport::REQ_SET_DESTINATION => {
                let (w, h) = (msg.i32()?, msg.i32()?);
                msg.finish()?;
                let surf = client.surfaces.get_mut(&surface_id).ok_or_else(|| {
                    ProtoError::new(vp_id, wp_viewport::ERR_NO_SURFACE, "wl_surface destroyed")
                })?;
                if w == -1 && h == -1 {
                    surf.pending.viewport_dst = Some(None);
                } else if w > 0 && h > 0 {
                    surf.pending.viewport_dst = Some(Some((w, h)));
                } else {
                    return Err(ProtoError::new(
                        vp_id,
                        wp_viewport::ERR_BAD_VALUE,
                        "invalid wp_viewport.set_destination dimensions",
                    ));
                }
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(vp_id, "wp_viewport", opcode)),
        }
    }

    pub(super) fn handle_fractional_scale_manager(
        &mut self,
        client_id: u64,
        mgr_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        let scale_120 = self.output.scale_120;
        let client = self.client_mut(client_id);
        let mut msg = Msg::new(mgr_id, payload, &mut client.rx_fds);
        match opcode {
            wp_fractional_scale_manager_v1::REQ_DESTROY => {
                msg.finish()?;
                client.destroy_object(mgr_id);
                Ok(())
            }
            wp_fractional_scale_manager_v1::REQ_GET_FRACTIONAL_SCALE => {
                let (fs_id, surface_id) = (msg.new_id()?, msg.object()?);
                msg.finish()?;
                let surf = client
                    .surfaces
                    .get_mut(&surface_id)
                    .ok_or_else(|| ProtoError::invalid_object("wl_surface", surface_id))?;
                if surf.fractional_scale_id.is_some() {
                    return Err(ProtoError::new(
                        mgr_id,
                        wp_fractional_scale_manager_v1::ERR_FRACTIONAL_SCALE_EXISTS,
                        "surface already has a wp_fractional_scale_v1",
                    ));
                }
                surf.fractional_scale_id = Some(fs_id);
                if client.alloc_object(fs_id, ObjectKind::FractionalScale { surface_id }) {
                    let mut ev =
                        WireEncoder::new(fs_id, wp_fractional_scale_v1::EVT_PREFERRED_SCALE);
                    ev.u32(scale_120);
                    client.send(ev);
                }
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(
                mgr_id,
                "wp_fractional_scale_manager_v1",
                opcode,
            )),
        }
    }

    pub(super) fn handle_fractional_scale(
        &mut self,
        client_id: u64,
        fs_id: u32,
        surface_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        if opcode != wp_fractional_scale_v1::REQ_DESTROY {
            return Err(ProtoError::unknown_opcode(
                fs_id,
                "wp_fractional_scale_v1",
                opcode,
            ));
        }
        let client = self.client_mut(client_id);
        Msg::new(fs_id, payload, &mut client.rx_fds).finish()?;
        if let Some(surf) = client.surfaces.get_mut(&surface_id)
            && surf.fractional_scale_id == Some(fs_id)
        {
            surf.fractional_scale_id = None;
        }
        client.destroy_object(fs_id);
        Ok(())
    }

    pub(super) fn handle_single_pixel_buffer_manager(
        &mut self,
        client_id: u64,
        mgr_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        let client = self.client_mut(client_id);
        let mut msg = Msg::new(mgr_id, payload, &mut client.rx_fds);
        match opcode {
            wp_single_pixel_buffer_manager_v1::REQ_DESTROY => {
                msg.finish()?;
                client.destroy_object(mgr_id);
                Ok(())
            }
            wp_single_pixel_buffer_manager_v1::REQ_CREATE_U32_RGBA_BUFFER => {
                let buf_id = msg.new_id()?;
                let rgba = [msg.u32()?, msg.u32()?, msg.u32()?, msg.u32()?];
                msg.finish()?;
                if client.alloc_object(buf_id, ObjectKind::Buffer) {
                    let token = BufferReleaseToken::new(client_id, buf_id);
                    let buf = SinglePixelBuffer::new(rgba, token);
                    client
                        .buffers
                        .insert(buf_id, SurfaceBuffer::SinglePixel(Arc::new(buf)));
                }
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(
                mgr_id,
                "wp_single_pixel_buffer_manager_v1",
                opcode,
            )),
        }
    }

    pub(super) fn handle_presentation(
        &mut self,
        client_id: u64,
        pres_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        let client = self.client_mut(client_id);
        let mut msg = Msg::new(pres_id, payload, &mut client.rx_fds);
        match opcode {
            wp_presentation::REQ_DESTROY => {
                msg.finish()?;
                client.destroy_object(pres_id);
                Ok(())
            }
            wp_presentation::REQ_FEEDBACK => {
                let (surface_id, fb_id) = (msg.object()?, msg.new_id()?);
                msg.finish()?;
                if !client.surfaces.contains_key(&surface_id) {
                    return Err(ProtoError::invalid_object("wl_surface", surface_id));
                }
                if client.alloc_object(fb_id, ObjectKind::PresentationFeedback)
                    && let Some(surf) = client.surfaces.get_mut(&surface_id)
                {
                    surf.pending.presentation_feedbacks.push(fb_id);
                }
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(
                pres_id,
                "wp_presentation",
                opcode,
            )),
        }
    }
}
