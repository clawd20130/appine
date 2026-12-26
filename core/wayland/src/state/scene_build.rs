//! Window stack focus management, virtual output reconfiguration, VSync frame callbacks,
//! `wp_presentation_feedback` resolution, buffer upload acknowledgement, scene snapshot assembly,
//! and hit-testing.

use crate::protocol::{wl_callback, wl_keyboard, wl_shm, wp_fractional_scale_v1, xdg_toplevel};
use crate::scene::{
    LayerKind, OutputConfig, PresentTime, Rect, SceneLayer, SceneSnapshot, WindowSummary,
};
use crate::shm::BufferReleaseToken;
use crate::wire::WireEncoder;

use super::{
    ClientState, CompositorEffects, CompositorState, MAX_POPUP_DEPTH, MAX_SUBSURFACE_DEPTH,
    SurfaceKey, SurfaceRole, WindowEntry,
};

impl CompositorState {
    pub(super) fn reconcile_focus(&mut self, effects: &mut CompositorEffects) {
        let new_kb = self.window_stack.last().map(|w| SurfaceKey {
            client_id: w.client_id,
            surface_id: w.surface_id,
        });
        if new_kb == self.keyboard_focus {
            return;
        }
        let old_kb = self.keyboard_focus.take();
        self.keyboard_focus = new_kb;

        if let Some(old) = old_kb {
            let serial = self.alloc_serial();
            if let Some(client) = self.clients.get(&old.client_id) {
                for &(kb_id, _) in &client.keyboards {
                    let mut ev = WireEncoder::new(kb_id, wl_keyboard::EVT_LEAVE);
                    ev.u32(serial).u32(old.surface_id);
                    client.send(ev);
                }
            }
        }
        if let Some(new) = new_kb {
            let serial = self.alloc_serial();
            let pressed = self.pressed_keys.clone();
            let mods = self.mods;
            if let Some(client) = self.clients.get(&new.client_id) {
                for &(kb_id, _) in &client.keyboards {
                    let mut enter = WireEncoder::new(kb_id, wl_keyboard::EVT_ENTER);
                    enter.u32(serial).u32(new.surface_id).u32_array(&pressed);
                    client.send(enter);

                    let mut mod_ev = WireEncoder::new(kb_id, wl_keyboard::EVT_MODIFIERS);
                    mod_ev
                        .u32(serial)
                        .u32(mods.0)
                        .u32(mods.1)
                        .u32(mods.2)
                        .u32(mods.3);
                    client.send(mod_ev);
                }
            }
            if old_kb.map(|k| k.client_id) != Some(new.client_id) {
                self.send_selection_to_client(new.client_id);
            }
        }

        self.sync_text_input_focus(old_kb, new_kb, effects);

        let toplevels: Vec<(u64, u32)> = self
            .window_stack
            .iter()
            .map(|w| (w.client_id, w.toplevel_id))
            .collect();
        for (cid, tl_id) in toplevels {
            self.send_toplevel_configure(cid, tl_id);
        }
        self.update_pointer_constraint();
        effects.request_frame = true;
    }

    pub(crate) fn window_summaries(&self) -> (Vec<WindowSummary>, Option<u64>) {
        let active_id = self.window_stack.last().map(|w| w.window_id);
        let mut out = Vec::with_capacity(self.window_stack.len());
        for w in &self.window_stack {
            if let Some(tl) = self
                .clients
                .get(&w.client_id)
                .and_then(|c| c.toplevels.get(&w.toplevel_id))
            {
                out.push(WindowSummary {
                    id: w.window_id,
                    title: tl.title.clone(),
                    app_id: tl.app_id.clone(),
                    active: active_id == Some(w.window_id),
                });
            }
        }
        (out, active_id)
    }

    pub(super) fn record_windows_change(&mut self, effects: &mut CompositorEffects) {
        let current = self.window_summaries();
        if current != self.last_windows {
            self.last_windows = current.clone();
            effects.windows_changed = Some(current);
        }
    }

    pub(crate) fn set_output(&mut self, mut output: OutputConfig) -> CompositorEffects {
        let mut effects = CompositorEffects::default();
        output.refresh_mhz = self.output.with_refresh_mhz(output.refresh_mhz).refresh_mhz;
        if output == self.output {
            return effects;
        }
        if output.physical_width == self.output.physical_width
            && output.physical_height == self.output.physical_height
            && output.scale_120 == self.output.scale_120
        {
            self.set_output_refresh_mhz(output.refresh_mhz);
            return effects;
        }
        self.output = output;

        self.pointer_pos.0 = self
            .pointer_pos
            .0
            .clamp(0.0, output.logical_width().saturating_sub(1).max(0) as f64);
        self.pointer_pos.1 = self
            .pointer_pos
            .1
            .clamp(0.0, output.logical_height().saturating_sub(1).max(0) as f64);

        for client in self.clients.values() {
            for &(oid, ver) in &client.outputs {
                client.send_output_info(oid, ver, output);
            }
            for surf in client.surfaces.values() {
                if let Some(fs_id) = surf.fractional_scale_id {
                    let mut ev =
                        WireEncoder::new(fs_id, wp_fractional_scale_v1::EVT_PREFERRED_SCALE);
                    ev.u32(output.scale_120);
                    client.send(ev);
                }
            }
        }

        let targets: Vec<(u64, u32)> = self
            .clients
            .iter()
            .flat_map(|(&cid, c)| {
                c.toplevels
                    .keys()
                    .filter(|&&tl_id| c.toplevel_initial_configured(tl_id))
                    .map(move |&tl_id| (cid, tl_id))
            })
            .collect();
        for (cid, tl_id) in targets {
            self.send_toplevel_configure(cid, tl_id);
        }
        effects.request_frame = true;
        effects
    }

    pub(crate) fn set_output_refresh_mhz(&mut self, refresh_mhz: u32) {
        let next = self.output.with_refresh_mhz(refresh_mhz);
        if next.refresh_mhz == self.output.refresh_mhz {
            return;
        }
        self.output = next;
        for client in self.clients.values() {
            for &(oid, ver) in &client.outputs {
                client.send_output_mode(oid, ver, self.output);
            }
        }
    }

    pub(crate) fn activate_window(&mut self, window_id: u64) -> CompositorEffects {
        let mut effects = CompositorEffects::default();
        if let Some(pos) = self
            .window_stack
            .iter()
            .position(|w| w.window_id == window_id)
        {
            let entry = self.window_stack.remove(pos);
            self.window_stack.push(entry);
            self.dismiss_all_popups(&mut effects);
            self.reconcile_focus(&mut effects);
            self.record_windows_change(&mut effects);
            effects.request_frame = true;
        }
        effects
    }

    pub(crate) fn close_window(&mut self, window_id: u64) {
        if let Some(entry) = self.window_stack.iter().find(|w| w.window_id == window_id)
            && let Some(client) = self.clients.get(&entry.client_id)
        {
            client.send(WireEncoder::new(entry.toplevel_id, xdg_toplevel::EVT_CLOSE));
        }
    }

    fn collect_surface_tree_keys(
        client: &ClientState,
        surface_id: u32,
        out: &mut Vec<SurfaceKey>,
        depth: usize,
    ) {
        if depth > MAX_SUBSURFACE_DEPTH {
            return;
        }
        let Some(surf) = client.surfaces.get(&surface_id) else {
            return;
        };
        for &child_id in &surf.subsurfaces_below {
            Self::collect_surface_tree_keys(client, child_id, out, depth + 1);
        }
        if surf.is_mapped() {
            out.push(SurfaceKey {
                client_id: client.id,
                surface_id,
            });
        }
        for &child_id in &surf.subsurfaces_above {
            Self::collect_surface_tree_keys(client, child_id, out, depth + 1);
        }
    }

    fn collect_popup_keys(
        client: &ClientState,
        parent_xdg_id: u32,
        out: &mut Vec<SurfaceKey>,
        depth: usize,
    ) {
        if depth > MAX_POPUP_DEPTH {
            return;
        }
        let mut child_popups: Vec<u32> = client
            .popups
            .iter()
            .filter_map(|(&pid, p)| {
                (p.mapped && p.parent_xdg_surface_id == parent_xdg_id).then_some(pid)
            })
            .collect();
        child_popups.sort_unstable();

        for pid in child_popups {
            let p = &client.popups[&pid];
            Self::collect_surface_tree_keys(client, p.surface_id, out, 0);
            Self::collect_popup_keys(client, p.xdg_surface_id, out, depth + 1);
        }
    }

    fn visible_surface_keys(&self) -> Vec<SurfaceKey> {
        let mut out = Vec::new();
        let Some(root) = self.active_root_window() else {
            return out;
        };

        if let Some(client) = self.clients.get(&root.client_id) {
            Self::collect_surface_tree_keys(client, root.surface_id, &mut out, 0);
            Self::collect_popup_keys(client, root.xdg_surface_id, &mut out, 0);
        }

        for &w in &self.window_stack {
            if w.window_id == root.window_id || w.client_id != root.client_id {
                continue;
            }
            let Some(client) = self.clients.get(&w.client_id) else {
                continue;
            };
            if !is_dialog_of(client, w.toplevel_id, root.toplevel_id) {
                continue;
            }
            Self::collect_surface_tree_keys(client, w.surface_id, &mut out, 0);
            Self::collect_popup_keys(client, w.xdg_surface_id, &mut out, 0);
        }

        if self.cursor_visible
            && let Some(cur) = self.cursor
            && let Some(client) = self.clients.get(&cur.client_id)
            && client
                .surfaces
                .get(&cur.surface_id)
                .is_some_and(|s| s.is_mapped())
        {
            Self::collect_surface_tree_keys(client, cur.surface_id, &mut out, 0);
        }

        out
    }

    /// Fires pending `wl_surface.frame` callbacks only for currently visible mapped surfaces
    /// (active root toplevel, its subsurfaces, popups, descendant dialogs, and active cursor),
    /// preventing hidden background windows from wasting CPU rendering off-screen frames.
    pub(crate) fn on_vsync(&mut self, timestamp_ms: u32) {
        let visible = self.visible_surface_keys();
        for skey in visible {
            let Some(client) = self.clients.get_mut(&skey.client_id) else {
                continue;
            };
            let to_fire = match client.surfaces.get_mut(&skey.surface_id) {
                Some(surf) if surf.is_mapped() && !surf.committed.frame_callbacks.is_empty() => {
                    std::mem::take(&mut surf.committed.frame_callbacks)
                }
                _ => continue,
            };
            for cb_id in to_fire {
                let mut done = WireEncoder::new(cb_id, wl_callback::EVT_DONE);
                done.u32(timestamp_ms);
                client.send(done);
                client.destroy_object(cb_id);
            }
        }
    }

    /// Resolves the `wp_presentation_feedback` of every content update committed up to
    /// `commit_seq` (see [`crate::Compositor::frame_presented`]): per surface, the newest such update
    /// is `presented` at `time` when the frame reached the screen and the surface is visible, and
    /// all others are `discarded` (superseded, hidden, or the frame was dropped).
    pub(crate) fn frame_presented(&mut self, commit_seq: u64, time: Option<PresentTime>) {
        if !self.presentation_pending() {
            return;
        }
        let visible = if time.is_some() {
            self.visible_surface_keys()
        } else {
            Vec::new()
        };
        let refresh_ns = match self.output.refresh_mhz {
            0 => 0,
            mhz => (1_000_000_000_000u64 / u64::from(mhz)).min(u64::from(u32::MAX)) as u32,
        };
        for client in self.clients.values_mut() {
            // (commit seq, feedback, presented), answered in commit order across surfaces.
            let mut due: Vec<(u64, u32, bool)> = Vec::new();
            for (&surface_id, surf) in &mut client.surfaces {
                let queue = &mut surf.committed.presentation_feedbacks;
                if queue.is_empty() {
                    continue;
                }
                let shown = time.is_some()
                    && visible.contains(&SurfaceKey {
                        client_id: client.id,
                        surface_id,
                    });
                queue.retain(|fb| {
                    if fb.commit_seq > commit_seq {
                        return true;
                    }
                    let superseded = fb.superseded_at.is_some_and(|s| s <= commit_seq);
                    due.push((fb.commit_seq, fb.id, shown && !superseded));
                    false
                });
            }
            due.sort_by_key(|&(seq, ..)| seq);
            for (_, fb_id, presented) in due {
                let presented = time.filter(|_| presented).map(|t| (t, refresh_ns));
                client.send_presentation_feedback(fb_id, presented);
            }
        }
    }

    /// Enables or disables presentation (see [`crate::Compositor::set_presenting`]); disabling
    /// discards every queued `wp_presentation_feedback`.
    pub(crate) fn set_presenting(&mut self, presenting: bool) {
        self.presenting = presenting;
        if !presenting {
            self.frame_presented(u64::MAX, None);
        }
    }

    pub(crate) fn presentation_pending(&self) -> bool {
        self.clients.values().any(|c| {
            c.surfaces
                .values()
                .any(|s| !s.committed.presentation_feedbacks.is_empty())
        })
    }

    fn surface_tree_has_pending_frame_callbacks(
        client: &ClientState,
        surface_id: u32,
        depth: usize,
    ) -> bool {
        if depth > MAX_SUBSURFACE_DEPTH {
            return false;
        }
        let Some(surf) = client.surfaces.get(&surface_id) else {
            return false;
        };
        if surf.is_mapped() && !surf.committed.frame_callbacks.is_empty() {
            return true;
        }
        surf.subsurfaces_below
            .iter()
            .chain(surf.subsurfaces_above.iter())
            .any(|&child_id| {
                Self::surface_tree_has_pending_frame_callbacks(client, child_id, depth + 1)
            })
    }

    fn popup_tree_has_pending_frame_callbacks(
        client: &ClientState,
        parent_xdg_id: u32,
        depth: usize,
    ) -> bool {
        if depth > MAX_POPUP_DEPTH {
            return false;
        }
        client.popups.values().any(|p| {
            p.mapped
                && p.parent_xdg_surface_id == parent_xdg_id
                && (Self::surface_tree_has_pending_frame_callbacks(client, p.surface_id, 0)
                    || Self::popup_tree_has_pending_frame_callbacks(
                        client,
                        p.xdg_surface_id,
                        depth + 1,
                    ))
        })
    }

    pub(crate) fn has_pending_frame_callbacks(&self) -> bool {
        let Some(root) = self.active_root_window() else {
            return false;
        };

        if let Some(client) = self.clients.get(&root.client_id)
            && (Self::surface_tree_has_pending_frame_callbacks(client, root.surface_id, 0)
                || Self::popup_tree_has_pending_frame_callbacks(client, root.xdg_surface_id, 0))
        {
            return true;
        }

        for &w in &self.window_stack {
            if w.window_id == root.window_id || w.client_id != root.client_id {
                continue;
            }
            let Some(client) = self.clients.get(&w.client_id) else {
                continue;
            };
            if !is_dialog_of(client, w.toplevel_id, root.toplevel_id) {
                continue;
            }
            if Self::surface_tree_has_pending_frame_callbacks(client, w.surface_id, 0)
                || Self::popup_tree_has_pending_frame_callbacks(client, w.xdg_surface_id, 0)
            {
                return true;
            }
        }

        if self.cursor_visible
            && let Some(cur) = self.cursor
            && let Some(client) = self.clients.get(&cur.client_id)
            && client
                .surfaces
                .get(&cur.surface_id)
                .is_some_and(|s| s.is_mapped())
            && Self::surface_tree_has_pending_frame_callbacks(client, cur.surface_id, 0)
        {
            return true;
        }

        false
    }

    pub(crate) fn report_shm_error(
        &mut self,
        token: &BufferReleaseToken,
        reason: &str,
    ) -> CompositorEffects {
        if let Some(client) = self.clients.get_mut(&token.client_id) {
            client.protocol_error(token.object_id, wl_shm::ERR_INVALID_FD, reason);
            self.disconnect_client(token.client_id)
        } else {
            CompositorEffects::default()
        }
    }

    pub(crate) fn mark_layer_uploaded(
        &mut self,
        surface_uid: u64,
        buffer_generation: u64,
        token: &BufferReleaseToken,
    ) {
        if let Some(client) = self.clients.get_mut(&token.client_id) {
            client.emit_buffer_release(token);
            for surf in client.surfaces.values_mut() {
                if surf.uid == surface_uid && surf.committed.generation == buffer_generation {
                    surf.committed.damage_buffer.clear();
                    break;
                }
            }
        }
    }

    fn active_root_window(&self) -> Option<WindowEntry> {
        for &w in self.window_stack.iter().rev() {
            let is_root = self
                .clients
                .get(&w.client_id)
                .and_then(|c| c.toplevels.get(&w.toplevel_id))
                .is_some_and(|tl| tl.parent_toplevel_id.is_none());
            if is_root {
                return Some(w);
            }
        }
        self.window_stack.last().copied()
    }

    fn toplevel_origin(&self, client_id: u64, toplevel_id: u32) -> (i32, i32) {
        let Some(client) = self.clients.get(&client_id) else {
            return (0, 0);
        };
        let Some(tl) = client.toplevels.get(&toplevel_id) else {
            return (0, 0);
        };
        let Some(surf) = client.surfaces.get(&tl.surface_id) else {
            return (0, 0);
        };
        let geo = surf.effective_window_geometry();
        if tl.parent_toplevel_id.is_some() && !tl.fullscreen {
            let x = ((self.output.logical_width() as i64 - geo.width as i64) / 2 - geo.x as i64)
                .clamp(i32::MIN as i64, i32::MAX as i64) as i32;
            let y = ((self.output.logical_height() as i64 - geo.height as i64) / 2 - geo.y as i64)
                .clamp(i32::MIN as i64, i32::MAX as i64) as i32;
            (x, y)
        } else {
            (0i32.saturating_sub(geo.x), 0i32.saturating_sub(geo.y))
        }
    }

    pub(super) fn xdg_surface_global_geo_origin(
        &self,
        client_id: u64,
        xdg_surface_id: u32,
    ) -> (i32, i32) {
        self.xdg_surface_global_geo_origin_depth(client_id, xdg_surface_id, 0)
    }

    fn xdg_surface_global_geo_origin_depth(
        &self,
        client_id: u64,
        xdg_surface_id: u32,
        depth: usize,
    ) -> (i32, i32) {
        if depth > MAX_POPUP_DEPTH {
            return (0, 0);
        }
        let Some(client) = self.clients.get(&client_id) else {
            return (0, 0);
        };
        let Some(xs) = client.xdg_surfaces.get(&xdg_surface_id) else {
            return (0, 0);
        };
        let Some(surf) = client.surfaces.get(&xs.surface_id) else {
            return (0, 0);
        };
        let geo = surf.effective_window_geometry();
        match surf.role {
            SurfaceRole::XdgToplevel { toplevel_id, .. } => {
                let (sx, sy) = self.toplevel_origin(client_id, toplevel_id);
                (sx.saturating_add(geo.x), sy.saturating_add(geo.y))
            }
            SurfaceRole::XdgPopup { popup_id, .. } => {
                if let Some(p) = client.popups.get(&popup_id) {
                    let (px, py) = self.xdg_surface_global_geo_origin_depth(
                        client_id,
                        p.parent_xdg_surface_id,
                        depth + 1,
                    );
                    (
                        px.saturating_add(p.geometry_rel_parent.x),
                        py.saturating_add(p.geometry_rel_parent.y),
                    )
                } else {
                    (0, 0)
                }
            }
            _ => (0, 0),
        }
    }

    fn collect_surface_tree(
        client: &ClientState,
        surface_id: u32,
        origin: (i32, i32),
        kind: LayerKind,
        out: &mut Vec<(SurfaceKey, SceneLayer)>,
        depth: usize,
    ) {
        if depth > MAX_SUBSURFACE_DEPTH {
            return;
        }
        let Some(surf) = client.surfaces.get(&surface_id) else {
            return;
        };
        for &child_id in &surf.subsurfaces_below {
            if let Some(child) = client.surfaces.get(&child_id) {
                let pos = (
                    origin.0.saturating_add(child.committed.subsurface_pos.0),
                    origin.1.saturating_add(child.committed.subsurface_pos.1),
                );
                Self::collect_surface_tree(
                    client,
                    child_id,
                    pos,
                    LayerKind::Subsurface,
                    out,
                    depth + 1,
                );
            }
        }
        if let Some(buf) = &surf.committed.buffer {
            let (lw, lh) = surf.committed.logical_size;
            out.push((
                SurfaceKey {
                    client_id: client.id,
                    surface_id,
                },
                SceneLayer {
                    surface_uid: surf.uid,
                    kind,
                    dst_rect: Rect::new(origin.0, origin.1, lw, lh),
                    src_rect: surf.committed.src_rect_buf,
                    buffer_scale: surf.committed.buffer_scale,
                    buffer_transform: surf.committed.buffer_transform,
                    buffer: buf.clone(),
                    buffer_generation: surf.committed.generation,
                    damage_buffer: surf.committed.damage_buffer.clone(),
                    opaque: surf.is_opaque(),
                },
            ));
        }
        for &child_id in &surf.subsurfaces_above {
            if let Some(child) = client.surfaces.get(&child_id) {
                let pos = (
                    origin.0.saturating_add(child.committed.subsurface_pos.0),
                    origin.1.saturating_add(child.committed.subsurface_pos.1),
                );
                Self::collect_surface_tree(
                    client,
                    child_id,
                    pos,
                    LayerKind::Subsurface,
                    out,
                    depth + 1,
                );
            }
        }
    }

    fn collect_popups_for_xdg_surface(
        client: &ClientState,
        parent_xdg_id: u32,
        parent_geo_origin: (i32, i32),
        out: &mut Vec<(SurfaceKey, SceneLayer)>,
        depth: usize,
    ) {
        if depth > MAX_POPUP_DEPTH {
            return;
        }
        let mut child_popups: Vec<u32> = client
            .popups
            .iter()
            .filter_map(|(&pid, p)| {
                (p.mapped && p.parent_xdg_surface_id == parent_xdg_id).then_some(pid)
            })
            .collect();
        child_popups.sort_unstable();

        for pid in child_popups {
            let p = &client.popups[&pid];
            let Some(surf) = client.surfaces.get(&p.surface_id) else {
                continue;
            };
            let geo = surf.effective_window_geometry();
            let geo_origin = (
                parent_geo_origin.0.saturating_add(p.geometry_rel_parent.x),
                parent_geo_origin.1.saturating_add(p.geometry_rel_parent.y),
            );
            let surf_origin = (
                geo_origin.0.saturating_sub(geo.x),
                geo_origin.1.saturating_sub(geo.y),
            );
            Self::collect_surface_tree(client, p.surface_id, surf_origin, LayerKind::Popup, out, 0);
            Self::collect_popups_for_xdg_surface(
                client,
                p.xdg_surface_id,
                geo_origin,
                out,
                depth + 1,
            );
        }
    }

    pub(super) fn build_layers_with_keys(&self) -> Vec<(SurfaceKey, SceneLayer)> {
        let mut out = Vec::new();
        let Some(root) = self.active_root_window() else {
            return out;
        };

        if let Some(client) = self.clients.get(&root.client_id) {
            let origin = self.toplevel_origin(root.client_id, root.toplevel_id);
            let geo_origin =
                self.xdg_surface_global_geo_origin(root.client_id, root.xdg_surface_id);
            Self::collect_surface_tree(
                client,
                root.surface_id,
                origin,
                LayerKind::Toplevel,
                &mut out,
                0,
            );
            Self::collect_popups_for_xdg_surface(
                client,
                root.xdg_surface_id,
                geo_origin,
                &mut out,
                0,
            );
        }

        for &w in &self.window_stack {
            if w.window_id == root.window_id || w.client_id != root.client_id {
                continue;
            }
            let Some(client) = self.clients.get(&w.client_id) else {
                continue;
            };
            if !is_dialog_of(client, w.toplevel_id, root.toplevel_id) {
                continue;
            }
            let origin = self.toplevel_origin(w.client_id, w.toplevel_id);
            let geo_origin = self.xdg_surface_global_geo_origin(w.client_id, w.xdg_surface_id);
            Self::collect_surface_tree(
                client,
                w.surface_id,
                origin,
                LayerKind::Dialog,
                &mut out,
                0,
            );
            Self::collect_popups_for_xdg_surface(client, w.xdg_surface_id, geo_origin, &mut out, 0);
        }

        out
    }

    pub(crate) fn snapshot(&self) -> SceneSnapshot {
        let mut pairs = self.build_layers_with_keys();
        let mut has_client_cursor = false;

        if self.cursor_visible
            && let Some(cur) = self.cursor
            && let Some(client) = self.clients.get(&cur.client_id)
            && let Some(surf) = client.surfaces.get(&cur.surface_id)
            && surf.is_mapped()
        {
            let cx = (self.pointer_pos.0.round() as i32).saturating_sub(cur.hotspot_x);
            let cy = (self.pointer_pos.1.round() as i32).saturating_sub(cur.hotspot_y);
            let before = pairs.len();
            Self::collect_surface_tree(
                client,
                cur.surface_id,
                (cx, cy),
                LayerKind::Cursor,
                &mut pairs,
                0,
            );
            has_client_cursor = pairs.len() > before;
        }

        SceneSnapshot {
            output: self.output,
            layers: pairs.into_iter().map(|(_, l)| l).collect(),
            cursor_pos: self.cursor_visible.then_some(self.pointer_pos),
            has_client_cursor,
            commit_seq: self.commit_seq,
        }
    }

    pub(super) fn hit_test(&self, x: f64, y: f64) -> Option<(SurfaceKey, f64, f64, LayerKind)> {
        let layers = self.build_layers_with_keys();
        for (skey, layer) in layers.into_iter().rev() {
            let local_x = x - layer.dst_rect.x as f64;
            let local_y = y - layer.dst_rect.y as f64;
            if let Some(surf) = self
                .clients
                .get(&skey.client_id)
                .and_then(|c| c.surfaces.get(&skey.surface_id))
                && surf.accepts_input_at(local_x.floor() as i32, local_y.floor() as i32)
            {
                return Some((skey, local_x, local_y, layer.kind));
            }
        }
        None
    }
}

fn is_dialog_of(client: &ClientState, mut toplevel_id: u32, root_id: u32) -> bool {
    for _ in 0..MAX_POPUP_DEPTH {
        let Some(tl) = client.toplevels.get(&toplevel_id) else {
            return false;
        };
        match tl.parent_toplevel_id {
            Some(pid) if pid == root_id => return true,
            Some(pid) => toplevel_id = pid,
            None => return false,
        }
    }
    false
}
