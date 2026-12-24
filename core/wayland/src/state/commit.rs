//! Double-buffered `wl_surface.commit`, synchronized subsurface caching, damage transformation,
//! and region geometry helpers.

use crate::protocol::{wl_shm, wl_surface, wp_viewport, xdg_surface};
use crate::scene::{FRect, Rect};
use crate::shm::SurfaceBuffer;
use crate::wire::WireEncoder;

use super::{
    CompositorEffects, CompositorState, ProtoError, ProtoResult, QueuedPresentationFeedback,
    SubsurfaceOrderOp, SurfacePending, SurfaceRole, SurfaceState, WindowEntry,
};

impl CompositorState {
    pub(super) fn commit_surface(
        &mut self,
        client_id: u64,
        surface_id: u32,
        effects: &mut CompositorEffects,
    ) -> ProtoResult {
        let is_sync = self
            .clients
            .get(&client_id)
            .is_some_and(|c| c.is_subsurface_effectively_sync(surface_id));

        if is_sync {
            let client = self.client_mut(client_id);
            let Some(surf) = client.surfaces.get_mut(&surface_id) else {
                return Ok(());
            };
            let pending = std::mem::take(&mut surf.pending);
            let (superseded_buf, discarded_feedbacks) = merge_pending(&mut surf.cached, pending);
            surf.has_cached = true;
            if let Some(buf) = superseded_buf {
                client.emit_superseded_release(buf.release_token());
            }
            for fb_id in discarded_feedbacks {
                client.send_presentation_feedback(fb_id, None);
            }
            return Ok(());
        }

        let pending = {
            let client = self.client_mut(client_id);
            let Some(surf) = client.surfaces.get_mut(&surface_id) else {
                return Ok(());
            };
            std::mem::take(&mut surf.pending)
        };
        self.apply_surface_state(client_id, surface_id, pending, effects)
    }

    pub(super) fn apply_cached_subsurface_tree(
        &mut self,
        client_id: u64,
        surface_id: u32,
        effects: &mut CompositorEffects,
    ) -> ProtoResult {
        self.apply_cached_subsurface_tree_depth(client_id, surface_id, effects, 0)
    }

    fn apply_cached_subsurface_tree_depth(
        &mut self,
        client_id: u64,
        surface_id: u32,
        effects: &mut CompositorEffects,
        depth: usize,
    ) -> ProtoResult {
        if depth > super::MAX_SUBSURFACE_DEPTH {
            return Ok(());
        }
        let (cached, children) = {
            let client = self.client_mut(client_id);
            let Some(surf) = client.surfaces.get_mut(&surface_id) else {
                return Ok(());
            };
            if !surf.has_cached && surf.cached.is_empty_for_cache() {
                (None, surf.direct_subsurfaces())
            } else {
                surf.has_cached = false;
                (Some(std::mem::take(&mut surf.cached)), Vec::new())
            }
        };
        if let Some(state) = cached {
            self.apply_surface_state_depth(client_id, surface_id, state, effects, depth)?;
        } else {
            for child_id in children {
                self.apply_cached_subsurface_tree_depth(client_id, child_id, effects, depth + 1)?;
            }
        }
        Ok(())
    }

    fn apply_surface_state(
        &mut self,
        client_id: u64,
        surface_id: u32,
        pending: SurfacePending,
        effects: &mut CompositorEffects,
    ) -> ProtoResult {
        self.apply_surface_state_depth(client_id, surface_id, pending, effects, 0)
    }

    fn apply_surface_state_depth(
        &mut self,
        client_id: u64,
        surface_id: u32,
        pending: SurfacePending,
        effects: &mut CompositorEffects,
        depth: usize,
    ) -> ProtoResult {
        let role = self
            .clients
            .get(&client_id)
            .and_then(|c| c.surfaces.get(&surface_id))
            .map(|s| s.role)
            .unwrap_or(SurfaceRole::None);

        let attaching_non_null = matches!(pending.buffer, Some(Some(_)));
        let xdg_id_opt = match role {
            SurfaceRole::XdgToplevel { xdg_surface_id, .. }
            | SurfaceRole::XdgPopup { xdg_surface_id, .. } => Some(xdg_surface_id),
            _ => None,
        };

        if let Some(xdg_id) = xdg_id_opt {
            let (initial_sent, configured) = {
                let xs = &self.clients[&client_id].xdg_surfaces[&xdg_id];
                (xs.initial_configure_sent, xs.configured)
            };
            if attaching_non_null && !configured {
                return Err(ProtoError::new(
                    xdg_id,
                    xdg_surface::ERR_UNCONFIGURED_BUFFER,
                    "attached buffer to xdg_surface before acking initial configure",
                ));
            }
            if !initial_sent && !attaching_non_null {
                match role {
                    SurfaceRole::XdgToplevel { toplevel_id, .. } => {
                        self.send_toplevel_configure(client_id, toplevel_id);
                    }
                    SurfaceRole::XdgPopup { popup_id, .. } => {
                        self.send_popup_configure(client_id, popup_id);
                    }
                    _ => {}
                }
                if let Some(xs) = self
                    .clients
                    .get_mut(&client_id)
                    .and_then(|c| c.xdg_surfaces.get_mut(&xdg_id))
                {
                    xs.initial_configure_sent = true;
                }
            }
        }

        self.commit_seq += 1;
        let (commit_seq, presenting) = (self.commit_seq, self.presenting);
        let (was_mapped, now_mapped, children_to_sync, needs_vsync, changed_visuals) = {
            let client = self.client_mut(client_id);
            let Some(surf) = client.surfaces.get_mut(&surface_id) else {
                return Ok(());
            };
            let was_mapped = surf.committed.buffer.is_some();
            let prev_dims = surf
                .committed
                .buffer
                .as_ref()
                .map(|b| (b.width(), b.height()));

            let mut superseded_buffer = None;
            let mut visual_change = false;
            if let Some(opt_buf) = pending.buffer {
                if let Some(ref new_buf) = opt_buf
                    && let Err(err) = new_buf.validate_backing_size()
                {
                    return Err(ProtoError::new(
                        new_buf.release_token().object_id,
                        wl_shm::ERR_INVALID_FD,
                        format!("wl_shm buffer backing invalid on commit: {err}"),
                    ));
                }
                if opt_buf.is_some() || was_mapped {
                    visual_change = true;
                }
                superseded_buffer = surf.committed.buffer.take();
                surf.committed.buffer = opt_buf;
            }
            apply_change(
                &mut surf.committed.buffer_scale,
                pending.buffer_scale,
                &mut visual_change,
            );
            apply_change(
                &mut surf.committed.buffer_transform,
                pending.buffer_transform,
                &mut visual_change,
            );
            apply_change(
                &mut surf.committed.opaque_region,
                pending.opaque_region,
                &mut visual_change,
            );
            if let Some(input) = pending.input_region {
                surf.committed.input_region = input;
            }
            apply_change(
                &mut surf.committed.viewport_src,
                pending.viewport_src,
                &mut visual_change,
            );
            apply_change(
                &mut surf.committed.viewport_dst,
                pending.viewport_dst,
                &mut visual_change,
            );
            apply_change(
                &mut surf.committed.xdg_window_geometry,
                pending.xdg_window_geometry.map(Some),
                &mut visual_change,
            );
            // Presentation feedback waits for the host to show this commit, like a frame callback.
            let has_new_feedbacks = !pending.presentation_feedbacks.is_empty();
            let needs_vsync =
                !pending.frame_callbacks.is_empty() || (presenting && has_new_feedbacks);
            surf.committed
                .frame_callbacks
                .extend(pending.frame_callbacks);

            if !pending.subsurface_order.is_empty() {
                let prev_below = surf.subsurfaces_below.clone();
                let prev_above = surf.subsurfaces_above.clone();
                for op in pending.subsurface_order {
                    apply_subsurface_order(surf, op, surface_id);
                }
                if surf.subsurfaces_below != prev_below || surf.subsurfaces_above != prev_above {
                    visual_change = true;
                }
            }

            if let Some(buf) = &surf.committed.buffer {
                let (bw, bh) = (buf.width(), buf.height());
                let scale = surf.committed.buffer_scale.max(1);
                let vp_id = surf.viewport_id.unwrap_or(surface_id);

                let src_buf = if let Some(vsrc) = surf.committed.viewport_src {
                    let sx = vsrc.x * scale as f64;
                    let sy = vsrc.y * scale as f64;
                    let sw = vsrc.width * scale as f64;
                    let sh = vsrc.height * scale as f64;
                    if sx < -1e-6
                        || sy < -1e-6
                        || sx + sw > bw as f64 + 1e-6
                        || sy + sh > bh as f64 + 1e-6
                    {
                        return Err(ProtoError::new(
                            vp_id,
                            wp_viewport::ERR_OUT_OF_BUFFER,
                            "wp_viewport source rectangle exceeds buffer bounds",
                        ));
                    }
                    Some(FRect::new(sx, sy, sw, sh))
                } else {
                    None
                };

                let (lw, lh) = if let Some((dw, dh)) = surf.committed.viewport_dst {
                    (dw, dh)
                } else if let Some(vsrc) = surf.committed.viewport_src {
                    if vsrc.width.fract().abs() > 1e-6 || vsrc.height.fract().abs() > 1e-6 {
                        return Err(ProtoError::new(
                            vp_id,
                            wp_viewport::ERR_BAD_SIZE,
                            "wp_viewport source size must be integer when destination is unset",
                        ));
                    }
                    (vsrc.width.round() as i32, vsrc.height.round() as i32)
                } else {
                    // Match Weston/Mutter/KWin/wlroots by tolerating buffers whose dimensions are
                    // not exact multiples of `buffer_scale` (for example, Chromium Ozone attaching
                    // Adwaita's 9x16 I-beam cursor bitmap at scale 2 without a wp_viewport). Using
                    // ceiling division keeps `surface_damage_to_buffer` covering trailing pixels.
                    (
                        (bw as u32).div_ceil(scale as u32) as i32,
                        (bh as u32).div_ceil(scale as u32) as i32,
                    )
                };

                surf.committed.logical_size = (lw.max(1), lh.max(1));
                surf.committed.src_rect_buf = src_buf;

                let full_buf = Rect::new(0, 0, bw, bh);
                if !was_mapped || prev_dims != Some((bw, bh)) {
                    surf.committed.damage_buffer.clear();
                    surf.committed.damage_buffer.push(full_buf);
                    visual_change = true;
                } else {
                    for r in pending.damage_buffer {
                        let c = r.intersect(full_buf);
                        if !c.is_empty() {
                            push_bounded_damage(&mut surf.committed.damage_buffer, c);
                            visual_change = true;
                        }
                    }
                    for r in pending.damage_surface {
                        let mapped = surface_damage_to_buffer(
                            r,
                            surf.committed.logical_size,
                            scale,
                            src_buf,
                            surf.committed.viewport_dst.is_some(),
                            full_buf,
                        );
                        if !mapped.is_empty() {
                            push_bounded_damage(&mut surf.committed.damage_buffer, mapped);
                            visual_change = true;
                        }
                    }
                }
                if visual_change {
                    surf.committed.generation = surf.committed.generation.wrapping_add(1).max(1);
                }
            } else {
                surf.committed.logical_size = (0, 0);
                surf.committed.src_rect_buf = None;
                surf.committed.damage_buffer.clear();
                if was_mapped {
                    surf.committed.generation = surf.committed.generation.wrapping_add(1).max(1);
                    visual_change = true;
                }
            }

            if visual_change || has_new_feedbacks {
                for fb in &mut surf.committed.presentation_feedbacks {
                    if fb.superseded_at.is_none() {
                        fb.superseded_at = Some(commit_seq);
                    }
                }
            }
            let discarded_feedbacks = if presenting {
                surf.committed.presentation_feedbacks.extend(
                    pending.presentation_feedbacks.into_iter().map(|id| {
                        QueuedPresentationFeedback {
                            id,
                            commit_seq,
                            superseded_at: None,
                        }
                    }),
                );
                Vec::new()
            } else {
                pending.presentation_feedbacks
            };

            let now_mapped = surf.committed.buffer.is_some();
            let children = surf.direct_subsurfaces();

            if let Some(old_buf) = superseded_buffer {
                client.emit_superseded_release(old_buf.release_token());
            }
            for fb_id in discarded_feedbacks {
                client.send_presentation_feedback(fb_id, None);
            }

            // Apply pending subsurface position changes on parent commit.
            for &child_id in &children {
                if let Some(child) = client.surfaces.get_mut(&child_id)
                    && let Some(pos) = child.pending_subsurface_pos.take()
                    && child.committed.subsurface_pos != pos
                {
                    child.committed.subsurface_pos = pos;
                    visual_change = true;
                }
            }

            (was_mapped, now_mapped, children, needs_vsync, visual_change)
        };

        for child_id in children_to_sync {
            self.apply_cached_subsurface_tree_depth(client_id, child_id, effects, depth + 1)?;
        }

        match role {
            SurfaceRole::XdgToplevel {
                xdg_surface_id,
                toplevel_id,
            } => {
                if !was_mapped && now_mapped {
                    let window_id = {
                        let client = self.client_mut(client_id);
                        let tl = client.toplevels.get_mut(&toplevel_id).unwrap();
                        tl.mapped = true;
                        let wid = tl.window_id;
                        let outs: Vec<u32> = client.outputs.iter().map(|(id, _)| *id).collect();
                        let mut newly_entered = Vec::new();
                        if let Some(surf) = client.surfaces.get_mut(&surface_id) {
                            for oid in outs {
                                if !surf.entered_outputs.contains(&oid) {
                                    surf.entered_outputs.push(oid);
                                    newly_entered.push(oid);
                                }
                            }
                        }
                        for oid in newly_entered {
                            let mut ev = WireEncoder::new(surface_id, wl_surface::EVT_ENTER);
                            ev.u32(oid);
                            client.send(ev);
                        }
                        wid
                    };
                    self.window_stack.retain(|w| w.window_id != window_id);
                    self.window_stack.push(WindowEntry {
                        window_id,
                        client_id,
                        toplevel_id,
                        xdg_surface_id,
                        surface_id,
                    });
                    self.reconcile_focus(effects);
                    self.record_windows_change(effects);
                    effects.request_frame = true;
                } else if was_mapped && !now_mapped {
                    let window_id = {
                        let client = self.client_mut(client_id);
                        let wid = client.toplevels.get_mut(&toplevel_id).map(|tl| {
                            tl.mapped = false;
                            tl.window_id
                        });
                        if let Some(xs) = client.xdg_surfaces.get_mut(&xdg_surface_id) {
                            xs.initial_configure_sent = false;
                            xs.configured = false;
                            xs.pending_serials.clear();
                        }
                        wid
                    };
                    if let Some(wid) = window_id {
                        self.window_stack.retain(|w| w.window_id != wid);
                        self.reconcile_focus(effects);
                        self.record_windows_change(effects);
                        effects.request_frame = true;
                    }
                }
            }
            SurfaceRole::XdgPopup {
                xdg_surface_id,
                popup_id,
            } => {
                if !was_mapped && now_mapped {
                    if let Some(p) = self.client_mut(client_id).popups.get_mut(&popup_id) {
                        p.mapped = true;
                    }
                    effects.request_frame = true;
                } else if was_mapped && !now_mapped {
                    let client = self.client_mut(client_id);
                    if let Some(p) = client.popups.get_mut(&popup_id) {
                        p.mapped = false;
                    }
                    if let Some(xs) = client.xdg_surfaces.get_mut(&xdg_surface_id) {
                        xs.initial_configure_sent = false;
                        xs.configured = false;
                        xs.pending_serials.clear();
                    }
                    self.popup_grabs
                        .retain(|&(cid, pid)| !(cid == client_id && pid == popup_id));
                    effects.request_frame = true;
                }
            }
            _ => {}
        }

        if changed_visuals {
            effects.request_frame = true;
        } else if needs_vsync {
            effects.request_vsync = true;
        }
        Ok(())
    }
}

/// Applies a pending optional state update to `dst`, setting `*changed = true` only when the
/// value actually differs from the previously committed state.
fn apply_change<T: PartialEq>(dst: &mut T, pending: Option<T>, changed: &mut bool) {
    if let Some(val) = pending
        && *dst != val
    {
        *dst = val;
        *changed = true;
    }
}

/// Merges a new pending commit into cached state for a synchronized subsurface, returning any
/// superseded buffer and `wp_presentation_feedback` IDs so the caller can release/discard them
/// immediately.
fn merge_pending(
    dst: &mut SurfacePending,
    src: SurfacePending,
) -> (Option<SurfaceBuffer>, Vec<u32>) {
    let mut superseded = None;
    let discarded_feedbacks = if src.has_content_update() {
        std::mem::take(&mut dst.presentation_feedbacks)
    } else {
        Vec::new()
    };
    if let Some(opt_buf) = src.buffer {
        if let Some(Some(old)) = dst.buffer.replace(opt_buf) {
            superseded = Some(old);
        }
        dst.offset = src.offset;
    }
    dst.damage_surface.extend(src.damage_surface);
    dst.damage_buffer.extend(src.damage_buffer);
    if src.opaque_region.is_some() {
        dst.opaque_region = src.opaque_region;
    }
    if src.input_region.is_some() {
        dst.input_region = src.input_region;
    }
    if src.buffer_scale.is_some() {
        dst.buffer_scale = src.buffer_scale;
    }
    if src.buffer_transform.is_some() {
        dst.buffer_transform = src.buffer_transform;
    }
    dst.frame_callbacks.extend(src.frame_callbacks);
    dst.presentation_feedbacks
        .extend(src.presentation_feedbacks);
    if src.viewport_src.is_some() {
        dst.viewport_src = src.viewport_src;
    }
    if src.viewport_dst.is_some() {
        dst.viewport_dst = src.viewport_dst;
    }
    if src.xdg_window_geometry.is_some() {
        dst.xdg_window_geometry = src.xdg_window_geometry;
    }
    dst.subsurface_order.extend(src.subsurface_order);
    (superseded, discarded_feedbacks)
}

fn apply_subsurface_order(parent: &mut SurfaceState, op: SubsurfaceOrderOp, parent_id: u32) {
    let (child, sibling, above) = match op {
        SubsurfaceOrderOp::PlaceAbove { child, sibling } => (child, sibling, true),
        SubsurfaceOrderOp::PlaceBelow { child, sibling } => (child, sibling, false),
    };
    if child == sibling
        || (!parent.subsurfaces_below.contains(&child)
            && !parent.subsurfaces_above.contains(&child))
    {
        return;
    }
    parent.subsurfaces_below.retain(|&c| c != child);
    parent.subsurfaces_above.retain(|&c| c != child);

    if sibling == parent_id {
        if above {
            parent.subsurfaces_above.insert(0, child);
        } else {
            parent.subsurfaces_below.push(child);
        }
        return;
    }
    if let Some(pos) = parent.subsurfaces_below.iter().position(|&c| c == sibling) {
        parent
            .subsurfaces_below
            .insert(if above { pos + 1 } else { pos }, child);
    } else if let Some(pos) = parent.subsurfaces_above.iter().position(|&c| c == sibling) {
        parent
            .subsurfaces_above
            .insert(if above { pos + 1 } else { pos }, child);
    } else {
        parent.subsurfaces_above.push(child);
    }
}

/// Converts a `wl_surface.damage` rectangle in surface-local coordinates into buffer pixel
/// coordinates, safely handling saturating extents like `i32::MAX`.
fn surface_damage_to_buffer(
    r: Rect,
    logical_size: (i32, i32),
    scale: i32,
    src_buf: Option<FRect>,
    has_viewport_dst: bool,
    full_buf: Rect,
) -> Rect {
    if r.is_empty() {
        return Rect::ZERO;
    }
    let sx0 = (r.x as i64).clamp(0, logical_size.0 as i64);
    let sy0 = (r.y as i64).clamp(0, logical_size.1 as i64);
    let sx1 = (r.x as i64 + r.width as i64).clamp(0, logical_size.0 as i64);
    let sy1 = (r.y as i64 + r.height as i64).clamp(0, logical_size.1 as i64);
    if sx1 <= sx0 || sy1 <= sy0 {
        return Rect::ZERO;
    }

    // Per wp_viewporter, when set_destination is set without set_source, the entire buffer
    // (regardless of buffer_scale) maps onto logical_size = viewport_dst.
    let effective_src = src_buf.or_else(|| {
        has_viewport_dst
            .then(|| FRect::new(0.0, 0.0, full_buf.width as f64, full_buf.height as f64))
    });

    let mapped = if let Some(src) = effective_src {
        let lw = logical_size.0.max(1) as f64;
        let lh = logical_size.1.max(1) as f64;
        let bx0 = (src.x + (sx0 as f64 / lw) * src.width).floor() as i32;
        let by0 = (src.y + (sy0 as f64 / lh) * src.height).floor() as i32;
        let bx1 = (src.x + (sx1 as f64 / lw) * src.width).ceil() as i32;
        let by1 = (src.y + (sy1 as f64 / lh) * src.height).ceil() as i32;
        Rect::new(bx0, by0, bx1.saturating_sub(bx0), by1.saturating_sub(by0))
    } else {
        let s = scale.max(1) as i64;
        let bx0 = (sx0 * s).min(full_buf.width as i64) as i32;
        let by0 = (sy0 * s).min(full_buf.height as i64) as i32;
        let bx1 = (sx1 * s).min(full_buf.width as i64) as i32;
        let by1 = (sy1 * s).min(full_buf.height as i64) as i32;
        Rect::new(bx0, by0, bx1 - bx0, by1 - by0)
    };
    mapped.intersect(full_buf)
}

/// Maximum damage rectangles stored before collapsing into a single bounding box.
pub(super) const MAX_DAMAGE_RECTS: usize = 256;

/// Collapses `rects` in place into a single non-empty bounding box (or empty if all are empty).
pub(super) fn collapse_rects_to_bbox(rects: &mut Vec<Rect>) {
    let bbox = rects.drain(..).fold(Rect::ZERO, Rect::union);
    if !bbox.is_empty() {
        rects.push(bbox);
    }
}

/// Appends `rect` to `dst`, collapsing `dst` into a single bounding box once it reaches
/// `max_rects` so abusive clients cannot cause unbounded vector growth.
pub(super) fn push_bounded_rect(dst: &mut Vec<Rect>, rect: Rect, max_rects: usize) {
    if dst.len() >= max_rects {
        let bbox = dst.drain(..).fold(rect, Rect::union);
        if !bbox.is_empty() {
            dst.push(bbox);
        }
    } else {
        dst.push(rect);
    }
}

pub(super) fn push_bounded_damage(dst: &mut Vec<Rect>, rect: Rect) {
    push_bounded_rect(dst, rect, MAX_DAMAGE_RECTS);
}

/// Subtracts `sub` from `r`, pushing up to 4 remaining non-empty rectangles into `out`.
pub(super) fn subtract_rect(r: Rect, sub: Rect, out: &mut Vec<Rect>) {
    let inter = r.intersect(sub);
    if inter.is_empty() {
        out.push(r);
        return;
    }
    if inter.y > r.y {
        out.push(Rect::new(r.x, r.y, r.width, inter.y.saturating_sub(r.y)));
    }
    if inter.bottom() < r.bottom() {
        out.push(Rect::new(
            r.x,
            inter.bottom(),
            r.width,
            r.bottom().saturating_sub(inter.bottom()),
        ));
    }
    if inter.x > r.x {
        out.push(Rect::new(
            r.x,
            inter.y,
            inter.x.saturating_sub(r.x),
            inter.height,
        ));
    }
    if inter.right() < r.right() {
        out.push(Rect::new(
            inter.right(),
            inter.y,
            r.right().saturating_sub(inter.right()),
            inter.height,
        ));
    }
}
