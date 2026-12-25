//! `wl_seat` (`wl_pointer`, `wl_keyboard`, `wl_touch`) protocol handlers, popup grab dismissal,
//! pointer constraints (`zwp_pointer_constraints_v1`), relative pointer motion
//! (`zwp_relative_pointer_manager_v1`), and host input injection.

use appine_kernel::display::HostFd;

use crate::keymap;
use crate::protocol::{
    WL_DISPLAY_ID, wl_display, wl_keyboard, wl_pointer, wl_seat, wl_touch, xdg_popup,
    zwp_confined_pointer_v1, zwp_locked_pointer_v1, zwp_pointer_constraints_v1,
    zwp_relative_pointer_manager_v1, zwp_relative_pointer_v1,
};
use crate::scene::{LayerKind, Rect};
use crate::wire::{Fixed, WireEncoder};

use super::{
    ClientState, CompositorEffects, CompositorState, CursorState, MAX_SUBSURFACE_DEPTH, Msg,
    ObjectKind, PointerConstraintState, ProtoError, ProtoResult, SurfaceKey, SurfaceRole,
};

/// Maximum simultaneously pressed keys tracked in `wl_keyboard.enter` arrays.
const MAX_PRESSED_KEYS: usize = 256;

impl CompositorState {
    pub(super) fn handle_seat(
        &mut self,
        client_id: u64,
        seat_id: u32,
        version: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        match opcode {
            wl_seat::REQ_GET_POINTER => {
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(seat_id, payload, &mut client.rx_fds);
                let id = msg.new_id()?;
                msg.finish()?;
                if client.alloc_object(id, ObjectKind::Pointer { version }) {
                    client.pointers.push((id, version));
                }
                Ok(())
            }
            wl_seat::REQ_GET_KEYBOARD => {
                let serial = self.alloc_serial();
                let kb_focus = self.keyboard_focus;
                let pressed_keys = self.pressed_keys.clone();
                let mods = self.mods;
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(seat_id, payload, &mut client.rx_fds);
                let id = msg.new_id()?;
                msg.finish()?;
                if !client.alloc_object(id, ObjectKind::Keyboard { version }) {
                    return Ok(());
                }
                client.keyboards.push((id, version));

                match keymap::create_keymap_memfd() {
                    Ok((fd, size)) => {
                        let mut km = WireEncoder::new(id, wl_keyboard::EVT_KEYMAP);
                        km.u32(wl_keyboard::KEYMAP_FORMAT_XKB_V1)
                            .fd(HostFd::Memfd(fd))
                            .u32(size);
                        client.send(km);
                    }
                    Err(e) => {
                        return Err(ProtoError::new(
                            WL_DISPLAY_ID,
                            wl_display::ERR_NO_MEMORY,
                            format!("failed to create keymap memfd: {e:?}"),
                        ));
                    }
                }
                if version >= 4 {
                    let mut rep = WireEncoder::new(id, wl_keyboard::EVT_REPEAT_INFO);
                    rep.i32(25).i32(400);
                    client.send(rep);
                }
                if let Some(focus) = kb_focus
                    && focus.client_id == client_id
                {
                    let mut enter = WireEncoder::new(id, wl_keyboard::EVT_ENTER);
                    enter
                        .u32(serial)
                        .u32(focus.surface_id)
                        .u32_array(&pressed_keys);
                    client.send(enter);

                    let mut mod_ev = WireEncoder::new(id, wl_keyboard::EVT_MODIFIERS);
                    mod_ev
                        .u32(serial)
                        .u32(mods.0)
                        .u32(mods.1)
                        .u32(mods.2)
                        .u32(mods.3);
                    client.send(mod_ev);
                }
                Ok(())
            }
            wl_seat::REQ_GET_TOUCH => {
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(seat_id, payload, &mut client.rx_fds);
                let id = msg.new_id()?;
                msg.finish()?;
                if client.alloc_object(id, ObjectKind::Touch { version }) {
                    client.touches.push((id, version));
                }
                Ok(())
            }
            wl_seat::REQ_RELEASE => {
                let client = self.client_mut(client_id);
                Msg::new(seat_id, payload, &mut client.rx_fds).finish()?;
                client.destroy_object(seat_id);
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(seat_id, "wl_seat", opcode)),
        }
    }

    pub(super) fn handle_pointer(
        &mut self,
        client_id: u64,
        pointer_id: u32,
        opcode: u16,
        payload: &[u8],
        effects: &mut CompositorEffects,
    ) -> ProtoResult {
        match opcode {
            wl_pointer::REQ_SET_CURSOR => {
                let has_pointer_focus =
                    self.pointer_focus.is_some_and(|f| f.client_id == client_id);
                let client = self.client_mut(client_id);
                let mut msg = Msg::new(pointer_id, payload, &mut client.rx_fds);
                let (_serial, surface_id, hotspot_x, hotspot_y) =
                    (msg.u32()?, msg.object()?, msg.i32()?, msg.i32()?);
                msg.finish()?;

                if !has_pointer_focus {
                    return Ok(());
                }
                if surface_id == 0 {
                    if self.cursor.is_some_and(|c| c.client_id == client_id) {
                        self.cursor = None;
                        effects.request_frame = true;
                    }
                    return Ok(());
                }
                let surf = client
                    .surfaces
                    .get_mut(&surface_id)
                    .ok_or_else(|| ProtoError::invalid_object("wl_surface", surface_id))?;
                if surf.role != SurfaceRole::None && surf.role != SurfaceRole::Cursor {
                    return Err(ProtoError::new(
                        pointer_id,
                        wl_pointer::ERR_ROLE,
                        "surface already has a non-cursor role",
                    ));
                }
                surf.role = SurfaceRole::Cursor;
                self.cursor = Some(CursorState {
                    client_id,
                    surface_id,
                    hotspot_x,
                    hotspot_y,
                });
                effects.request_frame = true;
                Ok(())
            }
            wl_pointer::REQ_RELEASE => {
                let client = self.client_mut(client_id);
                Msg::new(pointer_id, payload, &mut client.rx_fds).finish()?;
                client.pointers.retain(|(id, _)| *id != pointer_id);
                client
                    .relative_pointers
                    .retain(|&(_, pid)| pid != pointer_id);
                client.destroy_object(pointer_id);
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(pointer_id, "wl_pointer", opcode)),
        }
    }

    pub(super) fn handle_keyboard(
        &mut self,
        client_id: u64,
        kb_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        if opcode != wl_keyboard::REQ_RELEASE {
            return Err(ProtoError::unknown_opcode(kb_id, "wl_keyboard", opcode));
        }
        let client = self.client_mut(client_id);
        Msg::new(kb_id, payload, &mut client.rx_fds).finish()?;
        client.keyboards.retain(|(id, _)| *id != kb_id);
        client.destroy_object(kb_id);
        Ok(())
    }

    pub(super) fn handle_touch(
        &mut self,
        client_id: u64,
        touch_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        if opcode != wl_touch::REQ_RELEASE {
            return Err(ProtoError::unknown_opcode(touch_id, "wl_touch", opcode));
        }
        let client = self.client_mut(client_id);
        Msg::new(touch_id, payload, &mut client.rx_fds).finish()?;
        client.touches.retain(|(id, _)| *id != touch_id);
        client.destroy_object(touch_id);
        Ok(())
    }

    fn surface_belongs_to_popup(&self, skey: SurfaceKey) -> bool {
        let Some(client) = self.clients.get(&skey.client_id) else {
            return false;
        };
        let mut cur = skey.surface_id;
        for _ in 0..=MAX_SUBSURFACE_DEPTH {
            let Some(surf) = client.surfaces.get(&cur) else {
                return false;
            };
            match surf.role {
                SurfaceRole::XdgPopup { .. } => return true,
                SurfaceRole::Subsurface {
                    parent_surface_id, ..
                } => cur = parent_surface_id,
                _ => return false,
            }
        }
        false
    }

    fn hit_inside_popup(&self, hit: Option<(SurfaceKey, f64, f64, LayerKind)>) -> bool {
        hit.is_some_and(|(skey, _, _, kind)| {
            kind == LayerKind::Popup || self.surface_belongs_to_popup(skey)
        })
    }

    pub(super) fn dismiss_all_popups(&mut self, effects: &mut CompositorEffects) {
        let grabs: Vec<(u64, u32)> = self.popup_grabs.drain(..).rev().collect();
        for (cid, pid) in grabs {
            if let Some(client) = self.clients.get_mut(&cid)
                && let Some(p) = client.popups.get_mut(&pid)
            {
                p.grabbed = false;
                client.send(WireEncoder::new(pid, xdg_popup::EVT_POPUP_DONE));
                effects.request_frame = true;
            }
        }
    }

    pub(crate) fn set_cursor_visible(&mut self, visible: bool) -> CompositorEffects {
        let mut effects = CompositorEffects::default();
        if self.cursor_visible != visible {
            self.cursor_visible = visible;
            effects.request_frame = true;
        }
        effects
    }

    pub(crate) fn pointer_motion_delta(
        &mut self,
        dx: f64,
        dy: f64,
        time_ms: u32,
    ) -> CompositorEffects {
        if !dx.is_finite() || !dy.is_finite() {
            return CompositorEffects::default();
        }
        // A later absolute position must not turn into one large relative jump.
        self.host_pointer_pos = None;
        let locked = self.pointer_locked();
        self.send_relative_motion(dx, dy, time_ms, locked);
        if locked {
            return CompositorEffects::default();
        }
        let nx = self.pointer_pos.0 + dx;
        let ny = self.pointer_pos.1 + dy;
        self.move_pointer(nx, ny, time_ms)
    }

    /// Host absolute pointer motion. While a `zwp_locked_pointer_v1` is active the cursor stays
    /// put and only `zwp_relative_pointer_v1` motion reaches the client.
    pub(crate) fn pointer_motion(&mut self, x: f64, y: f64, time_ms: u32) -> CompositorEffects {
        if !x.is_finite() || !y.is_finite() {
            return CompositorEffects::default();
        }
        let locked = self.pointer_locked();
        if let Some((px, py)) = self.host_pointer_pos.replace((x, y)) {
            self.send_relative_motion(x - px, y - py, time_ms, locked);
        }
        if locked {
            return CompositorEffects::default();
        }
        self.move_pointer(x, y, time_ms)
    }

    /// Moves the cursor to output position `(x, y)` (confined by an active
    /// `zwp_confined_pointer_v1`), updates pointer focus with `enter` / `leave` / `motion`, and
    /// re-evaluates pointer constraints.
    fn move_pointer(&mut self, x: f64, y: f64, time_ms: u32) -> CompositorEffects {
        let mut effects = CompositorEffects::default();
        let max_x = self.output.logical_width().saturating_sub(1).max(0) as f64;
        let max_y = self.output.logical_height().saturating_sub(1).max(0) as f64;
        let (x, y) = self.confine_point(x, y);
        let next = (x.clamp(0.0, max_x), y.clamp(0.0, max_y));
        if next != self.pointer_pos || !self.cursor_visible {
            self.pointer_pos = next;
            self.cursor_visible = true;
            effects.request_frame = true;
        }

        let hit = self.hit_test(self.pointer_pos.0, self.pointer_pos.1);
        let new_focus = hit.map(|(k, _, _, _)| k);

        if new_focus != self.pointer_focus {
            if let Some(old) = self.pointer_focus.take() {
                let serial = self.alloc_serial();
                if let Some(client) = self.clients.get(&old.client_id) {
                    for &(pid, ver) in &client.pointers {
                        let mut leave = WireEncoder::new(pid, wl_pointer::EVT_LEAVE);
                        leave.u32(serial).u32(old.surface_id);
                        client.send(leave);
                        if ver >= 5 {
                            client.send(WireEncoder::new(pid, wl_pointer::EVT_FRAME));
                        }
                    }
                }
            }
            if let Some((skey, lx, ly, _)) = hit {
                self.pointer_focus = Some(skey);
                let serial = self.alloc_serial();
                if let Some(client) = self.clients.get(&skey.client_id) {
                    for &(pid, ver) in &client.pointers {
                        let mut enter = WireEncoder::new(pid, wl_pointer::EVT_ENTER);
                        enter
                            .u32(serial)
                            .u32(skey.surface_id)
                            .fixed(Fixed::from_f64(lx))
                            .fixed(Fixed::from_f64(ly));
                        client.send(enter);
                        if ver >= 5 {
                            client.send(WireEncoder::new(pid, wl_pointer::EVT_FRAME));
                        }
                    }
                }
            }
        } else if let Some((skey, lx, ly, _)) = hit
            && let Some(client) = self.clients.get(&skey.client_id)
        {
            for &(pid, ver) in &client.pointers {
                let mut mot = WireEncoder::new(pid, wl_pointer::EVT_MOTION);
                mot.u32(time_ms)
                    .fixed(Fixed::from_f64(lx))
                    .fixed(Fixed::from_f64(ly));
                client.send(mot);
                if ver >= 5 {
                    client.send(WireEncoder::new(pid, wl_pointer::EVT_FRAME));
                }
            }
        }

        self.update_pointer_constraint();
        effects
    }

    pub(crate) fn pointer_button(
        &mut self,
        button: u32,
        pressed: bool,
        time_ms: u32,
    ) -> CompositorEffects {
        let mut effects = CompositorEffects::default();
        let hit = self.hit_test(self.pointer_pos.0, self.pointer_pos.1);

        if pressed && !self.popup_grabs.is_empty() && !self.hit_inside_popup(hit) {
            self.dismiss_all_popups(&mut effects);
        }

        if hit.map(|(k, _, _, _)| k) != self.pointer_focus {
            effects.merge(self.move_pointer(self.pointer_pos.0, self.pointer_pos.1, time_ms));
        }

        if let Some(focus) = self.pointer_focus {
            let serial = self.alloc_serial();
            let state = if pressed {
                wl_pointer::BUTTON_PRESSED
            } else {
                wl_pointer::BUTTON_RELEASED
            };
            if let Some(client) = self.clients.get(&focus.client_id) {
                for &(pid, ver) in &client.pointers {
                    let mut btn = WireEncoder::new(pid, wl_pointer::EVT_BUTTON);
                    btn.u32(serial).u32(time_ms).u32(button).u32(state);
                    client.send(btn);
                    if ver >= 5 {
                        client.send(WireEncoder::new(pid, wl_pointer::EVT_FRAME));
                    }
                }
            }
        }
        effects
    }

    fn send_pointer_axis_source(client: &super::ClientState, pid: u32, ver: u32, source: u32) {
        if ver >= 5 && source <= wl_pointer::AXIS_SOURCE_WHEEL_TILT {
            let mut src = WireEncoder::new(pid, wl_pointer::EVT_AXIS_SOURCE);
            src.u32(source);
            client.send(src);
        }
    }

    fn send_pointer_axis_component(
        client: &super::ClientState,
        pid: u32,
        ver: u32,
        axis: u32,
        value: Fixed,
        discrete: i32,
        time_ms: u32,
    ) {
        if discrete != 0 {
            if ver >= 8 {
                let mut v120 = WireEncoder::new(pid, wl_pointer::EVT_AXIS_VALUE120);
                v120.u32(axis).i32(discrete.saturating_mul(120));
                client.send(v120);
            } else if ver >= 5 {
                let mut disc = WireEncoder::new(pid, wl_pointer::EVT_AXIS_DISCRETE);
                disc.u32(axis).i32(discrete);
                client.send(disc);
            }
        }
        let mut ax = WireEncoder::new(pid, wl_pointer::EVT_AXIS);
        ax.u32(time_ms).u32(axis).fixed(value);
        client.send(ax);
    }

    pub(crate) fn pointer_axis(
        &mut self,
        horizontal: bool,
        value: f64,
        discrete: i32,
        source: u32,
        time_ms: u32,
    ) -> CompositorEffects {
        if horizontal {
            self.pointer_axis_frame(value, 0.0, discrete, 0, source, time_ms)
        } else {
            self.pointer_axis_frame(0.0, value, 0, discrete, source, time_ms)
        }
    }

    pub(crate) fn pointer_axis_frame(
        &mut self,
        dx: f64,
        dy: f64,
        discrete_x: i32,
        discrete_y: i32,
        source: u32,
        time_ms: u32,
    ) -> CompositorEffects {
        let mut effects = CompositorEffects::default();
        let axis_value = |v: f64, discrete: i32| {
            v.is_finite()
                .then(|| Fixed::from_f64(v))
                .filter(|&f| f != Fixed::ZERO || discrete != 0)
        };
        let x = axis_value(dx, discrete_x);
        let y = axis_value(dy, discrete_y);
        if x.is_none() && y.is_none() {
            return effects;
        }
        let hit = self.hit_test(self.pointer_pos.0, self.pointer_pos.1);
        if hit.map(|(k, _, _, _)| k) != self.pointer_focus {
            effects.merge(self.move_pointer(self.pointer_pos.0, self.pointer_pos.1, time_ms));
        }
        let Some(focus) = self.pointer_focus else {
            return effects;
        };
        if let Some(client) = self.clients.get(&focus.client_id) {
            let axes = [
                (wl_pointer::AXIS_VERTICAL_SCROLL, y, discrete_y),
                (wl_pointer::AXIS_HORIZONTAL_SCROLL, x, discrete_x),
            ];
            for &(pid, ver) in &client.pointers {
                Self::send_pointer_axis_source(client, pid, ver, source);
                for (axis, value, discrete) in axes {
                    if let Some(val) = value {
                        Self::send_pointer_axis_component(
                            client, pid, ver, axis, val, discrete, time_ms,
                        );
                    }
                }
                if ver >= 5 {
                    client.send(WireEncoder::new(pid, wl_pointer::EVT_FRAME));
                }
            }
        }
        effects
    }

    pub(crate) fn pointer_axis_stop(
        &mut self,
        stop_x: bool,
        stop_y: bool,
        source: u32,
        time_ms: u32,
    ) {
        if !stop_x && !stop_y {
            return;
        }
        let Some(focus) = self.pointer_focus else {
            return;
        };
        if let Some(client) = self.clients.get(&focus.client_id) {
            let stops = [
                (wl_pointer::AXIS_VERTICAL_SCROLL, stop_y),
                (wl_pointer::AXIS_HORIZONTAL_SCROLL, stop_x),
            ];
            for &(pid, ver) in &client.pointers {
                if ver < 5 {
                    continue;
                }
                Self::send_pointer_axis_source(client, pid, ver, source);
                for (axis, active) in stops {
                    if active {
                        let mut stop = WireEncoder::new(pid, wl_pointer::EVT_AXIS_STOP);
                        stop.u32(time_ms).u32(axis);
                        client.send(stop);
                    }
                }
                client.send(WireEncoder::new(pid, wl_pointer::EVT_FRAME));
            }
        }
    }

    pub(crate) fn key(&mut self, linux_keycode: u32, pressed: bool, time_ms: u32) {
        if pressed {
            if !self.pressed_keys.contains(&linux_keycode)
                && self.pressed_keys.len() < MAX_PRESSED_KEYS
            {
                self.pressed_keys.push(linux_keycode);
            }
        } else {
            self.pressed_keys.retain(|&k| k != linux_keycode);
        }
        let Some(focus) = self.keyboard_focus else {
            return;
        };
        let serial = self.alloc_serial();
        let state = if pressed {
            wl_keyboard::KEY_STATE_PRESSED
        } else {
            wl_keyboard::KEY_STATE_RELEASED
        };
        if let Some(client) = self.clients.get(&focus.client_id) {
            for &(kb_id, _) in &client.keyboards {
                let mut ev = WireEncoder::new(kb_id, wl_keyboard::EVT_KEY);
                ev.u32(serial).u32(time_ms).u32(linux_keycode).u32(state);
                client.send(ev);
            }
        }
    }

    pub(crate) fn modifiers(&mut self, depressed: u32, latched: u32, locked: u32, group: u32) {
        let new_mods = (depressed, latched, locked, group);
        if new_mods == self.mods {
            return;
        }
        self.mods = new_mods;
        let Some(focus) = self.keyboard_focus else {
            return;
        };
        let serial = self.alloc_serial();
        if let Some(client) = self.clients.get(&focus.client_id) {
            for &(kb_id, _) in &client.keyboards {
                let mut ev = WireEncoder::new(kb_id, wl_keyboard::EVT_MODIFIERS);
                ev.u32(serial)
                    .u32(depressed)
                    .u32(latched)
                    .u32(locked)
                    .u32(group);
                client.send(ev);
            }
        }
    }

    pub(crate) fn touch_down(
        &mut self,
        id: i32,
        x: f64,
        y: f64,
        time_ms: u32,
    ) -> CompositorEffects {
        let mut effects = CompositorEffects::default();
        if !x.is_finite() || !y.is_finite() {
            return effects;
        }
        if self.cursor_visible {
            self.cursor_visible = false;
            effects.request_frame = true;
        }
        let hit = self.hit_test(x, y);
        if !self.popup_grabs.is_empty() && !self.hit_inside_popup(hit) {
            self.dismiss_all_popups(&mut effects);
        }
        let Some((skey, lx, ly, _)) = hit else {
            return effects;
        };
        self.touch_points.insert(id, skey);
        let serial = self.alloc_serial();
        if let Some(client) = self.clients.get(&skey.client_id) {
            for &(tid, _) in &client.touches {
                let mut ev = WireEncoder::new(tid, wl_touch::EVT_DOWN);
                ev.u32(serial)
                    .u32(time_ms)
                    .u32(skey.surface_id)
                    .i32(id)
                    .fixed(Fixed::from_f64(lx))
                    .fixed(Fixed::from_f64(ly));
                client.send(ev);
            }
        }
        effects
    }

    pub(crate) fn touch_motion(&mut self, id: i32, x: f64, y: f64, time_ms: u32) {
        if !x.is_finite() || !y.is_finite() {
            return;
        }
        let Some(&skey) = self.touch_points.get(&id) else {
            return;
        };
        let layers = self.build_layers_with_keys();
        let origin = layers
            .iter()
            .find(|(k, _)| *k == skey)
            .map(|(_, l)| (l.dst_rect.x, l.dst_rect.y))
            .unwrap_or((0, 0));
        let (lx, ly) = (x - origin.0 as f64, y - origin.1 as f64);
        if let Some(client) = self.clients.get(&skey.client_id) {
            for &(tid, _) in &client.touches {
                let mut ev = WireEncoder::new(tid, wl_touch::EVT_MOTION);
                ev.u32(time_ms)
                    .i32(id)
                    .fixed(Fixed::from_f64(lx))
                    .fixed(Fixed::from_f64(ly));
                client.send(ev);
            }
        }
    }

    pub(crate) fn touch_up(&mut self, id: i32, time_ms: u32) {
        let Some(skey) = self.touch_points.remove(&id) else {
            return;
        };
        let serial = self.alloc_serial();
        if let Some(client) = self.clients.get(&skey.client_id) {
            for &(tid, _) in &client.touches {
                let mut ev = WireEncoder::new(tid, wl_touch::EVT_UP);
                ev.u32(serial).u32(time_ms).i32(id);
                client.send(ev);
            }
        }
    }

    pub(crate) fn touch_frame(&mut self) {
        for client in self.clients.values() {
            for &(tid, _) in &client.touches {
                client.send(WireEncoder::new(tid, wl_touch::EVT_FRAME));
            }
        }
    }

    pub(crate) fn touch_cancel(&mut self) {
        let mut cids = Vec::new();
        for (_, skey) in self.touch_points.drain() {
            if !cids.contains(&skey.client_id) {
                cids.push(skey.client_id);
            }
        }
        for cid in cids {
            if let Some(client) = self.clients.get(&cid) {
                for &(tid, _) in &client.touches {
                    client.send(WireEncoder::new(tid, wl_touch::EVT_CANCEL));
                }
            }
        }
    }
}

/// Looks up the `wl_region` argument `region_id` (`0`: infinite) as surface-local rectangles.
fn region_arg(client: &ClientState, region_id: u32) -> ProtoResult<Option<Vec<Rect>>> {
    if region_id == 0 {
        return Ok(None);
    }
    client
        .regions
        .get(&region_id)
        .cloned()
        .map(Some)
        .ok_or_else(|| ProtoError::invalid_object("wl_region", region_id))
}

/// Pointer constraints and relative pointer motion.
///
/// At most one constraint is active: the one on the pointer-focus surface or, walking up its
/// `wl_subsurface` parents, the nearest constrained ancestor (a nested compositor locks its main
/// surface while the pointer is over its subsurface layers), provided the pointer is inside the
/// constraint's region.
impl CompositorState {
    pub(super) fn handle_pointer_constraints(
        &mut self,
        client_id: u64,
        mgr_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        let client = self.client_mut(client_id);
        let mut msg = Msg::new(mgr_id, payload, &mut client.rx_fds);
        match opcode {
            zwp_pointer_constraints_v1::REQ_DESTROY => {
                msg.finish()?;
                client.destroy_object(mgr_id);
                Ok(())
            }
            zwp_pointer_constraints_v1::REQ_LOCK_POINTER
            | zwp_pointer_constraints_v1::REQ_CONFINE_POINTER => {
                let (id, surface_id, pointer_id, region_id, lifetime) = (
                    msg.new_id()?,
                    msg.object()?,
                    msg.object()?,
                    msg.object()?,
                    msg.u32()?,
                );
                msg.finish()?;
                if !client.surfaces.contains_key(&surface_id) {
                    return Err(ProtoError::invalid_object("wl_surface", surface_id));
                }
                if !matches!(
                    client.objects.get(&pointer_id),
                    Some(ObjectKind::Pointer { .. })
                ) {
                    return Err(ProtoError::invalid_object("wl_pointer", pointer_id));
                }
                let region = region_arg(client, region_id)?;
                let persistent = match lifetime {
                    zwp_pointer_constraints_v1::LIFETIME_ONESHOT => false,
                    zwp_pointer_constraints_v1::LIFETIME_PERSISTENT => true,
                    _ => {
                        return Err(ProtoError::new(
                            WL_DISPLAY_ID,
                            wl_display::ERR_INVALID_METHOD,
                            format!("invalid pointer constraint lifetime {lifetime}"),
                        ));
                    }
                };
                if client
                    .pointer_constraints
                    .values()
                    .any(|c| c.surface_id == surface_id)
                {
                    return Err(ProtoError::new(
                        mgr_id,
                        zwp_pointer_constraints_v1::ERR_ALREADY_CONSTRAINED,
                        "surface already has a pointer lock or confinement",
                    ));
                }
                let lock = opcode == zwp_pointer_constraints_v1::REQ_LOCK_POINTER;
                let kind = if lock {
                    ObjectKind::LockedPointer
                } else {
                    ObjectKind::ConfinedPointer
                };
                if client.alloc_object(id, kind) {
                    let state = PointerConstraintState {
                        lock,
                        surface_id,
                        persistent,
                        region,
                        pending_region: None,
                        hint: None,
                        pending_hint: None,
                    };
                    client.pointer_constraints.insert(id, state);
                    self.update_pointer_constraint();
                }
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(
                mgr_id,
                "zwp_pointer_constraints_v1",
                opcode,
            )),
        }
    }

    /// `zwp_locked_pointer_v1` and `zwp_confined_pointer_v1` requests; defunct objects accept
    /// them and ignore everything but `destroy`.
    pub(super) fn handle_pointer_constraint(
        &mut self,
        client_id: u64,
        id: u32,
        opcode: u16,
        payload: &[u8],
        effects: &mut CompositorEffects,
    ) -> ProtoResult {
        let client = self.client_mut(client_id);
        let lock = client.objects.get(&id) == Some(&ObjectKind::LockedPointer);
        let mut msg = Msg::new(id, payload, &mut client.rx_fds);
        match (lock, opcode) {
            (_, zwp_locked_pointer_v1::REQ_DESTROY) => {
                msg.finish()?;
                let warp = if self.active_constraint == Some((client_id, id)) {
                    self.active_constraint = None;
                    self.end_pointer_constraint(client_id, id, false, true)
                } else {
                    None
                };
                let client = self.client_mut(client_id);
                client.pointer_constraints.remove(&id);
                client.destroy_object(id);
                if let Some((wx, wy)) = warp {
                    self.host_pointer_pos = None;
                    effects.merge(self.move_pointer(wx, wy, 0));
                } else {
                    self.update_pointer_constraint();
                }
                Ok(())
            }
            (true, zwp_locked_pointer_v1::REQ_SET_CURSOR_POSITION_HINT) => {
                let (x, y) = (msg.fixed()?, msg.fixed()?);
                msg.finish()?;
                if let Some(c) = client.pointer_constraints.get_mut(&id) {
                    c.pending_hint = Some((x.to_f64(), y.to_f64()));
                }
                Ok(())
            }
            (true, zwp_locked_pointer_v1::REQ_SET_REGION)
            | (false, zwp_confined_pointer_v1::REQ_SET_REGION) => {
                let region_id = msg.object()?;
                msg.finish()?;
                let region = region_arg(client, region_id)?;
                if let Some(c) = client.pointer_constraints.get_mut(&id) {
                    c.pending_region = Some(region);
                }
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(
                id,
                if lock {
                    "zwp_locked_pointer_v1"
                } else {
                    "zwp_confined_pointer_v1"
                },
                opcode,
            )),
        }
    }

    pub(super) fn handle_relative_pointer_manager(
        &mut self,
        client_id: u64,
        mgr_id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        let client = self.client_mut(client_id);
        let mut msg = Msg::new(mgr_id, payload, &mut client.rx_fds);
        match opcode {
            zwp_relative_pointer_manager_v1::REQ_DESTROY => {
                msg.finish()?;
                client.destroy_object(mgr_id);
                Ok(())
            }
            zwp_relative_pointer_manager_v1::REQ_GET_RELATIVE_POINTER => {
                let (id, pointer_id) = (msg.new_id()?, msg.object()?);
                msg.finish()?;
                if !matches!(
                    client.objects.get(&pointer_id),
                    Some(ObjectKind::Pointer { .. })
                ) {
                    return Err(ProtoError::invalid_object("wl_pointer", pointer_id));
                }
                if client.alloc_object(id, ObjectKind::RelativePointer) {
                    client.relative_pointers.push((id, pointer_id));
                }
                Ok(())
            }
            _ => Err(ProtoError::unknown_opcode(
                mgr_id,
                "zwp_relative_pointer_manager_v1",
                opcode,
            )),
        }
    }

    pub(super) fn handle_relative_pointer(
        &mut self,
        client_id: u64,
        id: u32,
        opcode: u16,
        payload: &[u8],
    ) -> ProtoResult {
        if opcode != zwp_relative_pointer_v1::REQ_DESTROY {
            return Err(ProtoError::unknown_opcode(
                id,
                "zwp_relative_pointer_v1",
                opcode,
            ));
        }
        let client = self.client_mut(client_id);
        Msg::new(id, payload, &mut client.rx_fds).finish()?;
        client.relative_pointers.retain(|&(r, _)| r != id);
        client.destroy_object(id);
        Ok(())
    }

    /// Applies the double-buffered `set_region` / `set_cursor_position_hint` of constraints on
    /// `surface_id` on its `wl_surface.commit`, then re-evaluates the active constraint.
    pub(super) fn commit_pointer_constraints(&mut self, client_id: u64, surface_id: u32) {
        let Some(client) = self.clients.get_mut(&client_id) else {
            return;
        };
        for c in client.pointer_constraints.values_mut() {
            if c.surface_id == surface_id {
                if let Some(region) = c.pending_region.take() {
                    c.region = region;
                }
                if let Some(hint) = c.pending_hint.take() {
                    c.hint = Some(hint);
                }
            }
        }
        self.update_pointer_constraint();
    }

    /// Ends the constraints of a destroyed `wl_surface` (`unlocked` / `unconfined` if active); their
    /// objects stay inert until the client destroys them.
    pub(super) fn drop_surface_pointer_constraints(&mut self, client_id: u64, surface_id: u32) {
        if let Some((cid, id)) = self.active_constraint
            && cid == client_id
            && self.clients[&cid]
                .pointer_constraints
                .get(&id)
                .is_some_and(|c| c.surface_id == surface_id)
        {
            self.active_constraint = None;
            self.end_pointer_constraint(cid, id, true, false);
        }
        if let Some(client) = self.clients.get_mut(&client_id) {
            client
                .pointer_constraints
                .retain(|_, c| c.surface_id != surface_id);
        }
        self.update_pointer_constraint();
    }

    fn pointer_locked(&self) -> bool {
        self.active_constraint.is_some_and(|(cid, id)| {
            self.clients
                .get(&cid)
                .and_then(|c| c.pointer_constraints.get(&id))
                .is_some_and(|c| c.lock)
        })
    }

    /// Output position of a mapped surface's top-left corner.
    fn surface_origin(&self, skey: SurfaceKey) -> Option<(f64, f64)> {
        self.build_layers_with_keys()
            .into_iter()
            .find(|(k, _)| *k == skey)
            .map(|(_, l)| (l.dst_rect.x as f64, l.dst_rect.y as f64))
    }

    /// The constraint that should be active now (see the `impl` docs).
    fn wanted_pointer_constraint(&self) -> Option<(u64, u32)> {
        let focus = self.pointer_focus?;
        let client = self.clients.get(&focus.client_id)?;
        if client.pointer_constraints.is_empty() {
            return None;
        }
        let layers = self.build_layers_with_keys();
        if !layers.iter().any(|(k, _)| *k == focus) {
            return None;
        }
        let mut cur = focus.surface_id;
        for _ in 0..=MAX_SUBSURFACE_DEPTH {
            if let Some((&id, c)) = client
                .pointer_constraints
                .iter()
                .find(|(_, c)| c.surface_id == cur)
            {
                let (ox, oy) = layers
                    .iter()
                    .find(|(k, _)| {
                        *k == SurfaceKey {
                            client_id: focus.client_id,
                            surface_id: cur,
                        }
                    })
                    .map(|(_, l)| (l.dst_rect.x as f64, l.dst_rect.y as f64))?;
                let inside = match &c.region {
                    None => true,
                    Some(rects) => {
                        let lx = (self.pointer_pos.0 - ox).floor() as i32;
                        let ly = (self.pointer_pos.1 - oy).floor() as i32;
                        rects.iter().any(|r| r.contains_point(lx, ly))
                    }
                };
                return inside.then_some((focus.client_id, id));
            }
            match client.surfaces.get(&cur)?.role {
                SurfaceRole::Subsurface {
                    parent_surface_id, ..
                } => cur = parent_surface_id,
                _ => return None,
            }
        }
        None
    }

    /// Activates the wanted constraint (`locked` / `confined`) after deactivating the previous one
    /// (`unlocked` / `unconfined`; a oneshot constraint then becomes defunct).
    pub(super) fn update_pointer_constraint(&mut self) {
        if self.active_constraint.is_none()
            && self.pointer_focus.is_none_or(|f| {
                self.clients
                    .get(&f.client_id)
                    .is_none_or(|c| c.pointer_constraints.is_empty())
            })
        {
            return;
        }
        let want = self.wanted_pointer_constraint();
        if want == self.active_constraint {
            return;
        }
        if let Some((cid, id)) = self.active_constraint.take() {
            self.end_pointer_constraint(cid, id, true, false);
        }
        // Ending a oneshot constraint may make the wanted one defunct.
        let want = want.filter(|(cid, id)| {
            self.clients
                .get(cid)
                .is_some_and(|c| c.pointer_constraints.contains_key(id))
        });
        if let Some((cid, id)) = want
            && let Some(client) = self.clients.get(&cid)
            && let Some(c) = client.pointer_constraints.get(&id)
        {
            let opcode = if c.lock {
                zwp_locked_pointer_v1::EVT_LOCKED
            } else {
                zwp_confined_pointer_v1::EVT_CONFINED
            };
            client.send(WireEncoder::new(id, opcode));
            self.active_constraint = Some((cid, id));
        }
    }

    /// Deactivates constraint `id` (already cleared from `active_constraint`): sends `unlocked` /
    /// `unconfined` when `notify`, drops a oneshot constraint, and returns the clamped output
    /// warp position when `warp_hint` is true and a lock has a committed position hint.
    fn end_pointer_constraint(
        &mut self,
        client_id: u64,
        id: u32,
        notify: bool,
        warp_hint: bool,
    ) -> Option<(f64, f64)> {
        let client = self.clients.get_mut(&client_id)?;
        let c = client.pointer_constraints.get(&id).cloned()?;
        if notify {
            let opcode = if c.lock {
                zwp_locked_pointer_v1::EVT_UNLOCKED
            } else {
                zwp_confined_pointer_v1::EVT_UNCONFINED
            };
            client.send(WireEncoder::new(id, opcode));
        }
        if !c.persistent {
            client.pointer_constraints.remove(&id);
        }
        if warp_hint
            && c.lock
            && let Some((hx, hy)) = c.hint
            && let Some((ox, oy)) = self.surface_origin(SurfaceKey {
                client_id,
                surface_id: c.surface_id,
            })
        {
            return Some((ox + hx, oy + hy));
        }
        None
    }

    /// Clamps output position `(x, y)` into the region of an active `zwp_confined_pointer_v1`
    /// (nearest point of the region within the surface).
    fn confine_point(&self, x: f64, y: f64) -> (f64, f64) {
        let Some((cid, id)) = self.active_constraint else {
            return (x, y);
        };
        let Some(client) = self.clients.get(&cid) else {
            return (x, y);
        };
        let Some(c) = client.pointer_constraints.get(&id).filter(|c| !c.lock) else {
            return (x, y);
        };
        let skey = SurfaceKey {
            client_id: cid,
            surface_id: c.surface_id,
        };
        let (Some(surf), Some((ox, oy))) = (
            client.surfaces.get(&c.surface_id),
            self.surface_origin(skey),
        ) else {
            return (x, y);
        };
        let (lw, lh) = surf.committed.logical_size;
        let extent = Rect::new(0, 0, lw, lh);
        let full = [extent];
        let (lx, ly) = (x - ox, y - oy);
        c.region
            .as_deref()
            .unwrap_or(&full)
            .iter()
            .map(|r| r.intersect(extent))
            .filter(|r| !r.is_empty())
            .map(|r| {
                let cx = lx.clamp(r.x as f64, (r.right() - 1) as f64);
                let cy = ly.clamp(r.y as f64, (r.bottom() - 1) as f64);
                (cx, cy, (cx - lx).powi(2) + (cy - ly).powi(2))
            })
            .min_by(|a, b| a.2.total_cmp(&b.2))
            .map_or((x, y), |(cx, cy, _)| (ox + cx, oy + cy))
    }

    /// Sends `zwp_relative_pointer_v1.relative_motion` to the pointer-focus client, followed by
    /// `wl_pointer.frame` when `frame` (no `wl_pointer.motion` follows while locked).
    fn send_relative_motion(&self, dx: f64, dy: f64, time_ms: u32, frame: bool) {
        if dx == 0.0 && dy == 0.0 {
            return;
        }
        let Some(client) = self
            .pointer_focus
            .and_then(|f| self.clients.get(&f.client_id))
        else {
            return;
        };
        if client.relative_pointers.is_empty() {
            return;
        }
        let utime = u64::from(time_ms) * 1000;
        let (dx, dy) = (Fixed::from_f64(dx), Fixed::from_f64(dy));
        for &(rp, _) in &client.relative_pointers {
            let mut ev = WireEncoder::new(rp, zwp_relative_pointer_v1::EVT_RELATIVE_MOTION);
            ev.u32((utime >> 32) as u32)
                .u32(utime as u32)
                .fixed(dx)
                .fixed(dy)
                .fixed(dx)
                .fixed(dy);
            client.send(ev);
        }
        if frame {
            for &(pid, ver) in &client.pointers {
                if ver >= 5 {
                    client.send(WireEncoder::new(pid, wl_pointer::EVT_FRAME));
                }
            }
        }
    }
}
