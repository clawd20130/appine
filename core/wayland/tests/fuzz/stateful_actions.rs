//! Per-interface protocol request generators for Layer B [`FuzzClient`] across every advertised
//! global and every `ObjectKind`.

use std::os::fd::AsRawFd;

use appine_kernel::display::HostFd;
use appine_wayland::protocol::{
    GLOBALS, WL_DISPLAY_ID, wl_buffer, wl_compositor, wl_data_device, wl_data_device_manager,
    wl_data_offer, wl_data_source, wl_display, wl_keyboard, wl_output, wl_pointer, wl_region,
    wl_registry, wl_seat, wl_shm, wl_shm_pool, wl_subcompositor, wl_subsurface, wl_surface,
    wl_touch, wp_fractional_scale_manager_v1, wp_fractional_scale_v1, wp_presentation,
    wp_single_pixel_buffer_manager_v1, wp_viewport, wp_viewporter, xdg_popup, xdg_positioner,
    xdg_surface, xdg_toplevel, xdg_wm_base, zwp_confined_pointer_v1, zwp_linux_buffer_params_v1,
    zwp_linux_dmabuf_feedback_v1, zwp_linux_dmabuf_v1, zwp_locked_pointer_v1,
    zwp_pointer_constraints_v1, zwp_relative_pointer_manager_v1, zwp_relative_pointer_v1,
    zwp_text_input_manager_v3, zwp_text_input_v3, zxdg_decoration_manager_v1,
    zxdg_toplevel_decoration_v1,
};
use appine_wayland::wire::Fixed;

use appine_wayland::dmabuf::{DRM_FORMAT_MOD_INVALID, FORMATS};

use crate::harness::{ftruncate_fd, make_fuzz_dmabuf, make_fuzz_host_fd, make_memfd, wl_msg};
use crate::prng::Rng;
use crate::stateful_fuzz::{FuzzClient, TrackedPool};

impl FuzzClient {
    /// Issues one structure-aware (valid, boundary, out-of-order, or adversarial) protocol request.
    pub(crate) fn step_request(&mut self, rng: &mut Rng) {
        if self.dead {
            return;
        }
        if rng.chance(1, 40) {
            self.stalled_reader = !self.stalled_reader;
        }

        // Without the dma-buf global the draws are exactly those of a compositor without it.
        match rng.gen_usize(if self.dmabuf { 35 } else { 31 }) {
            0 => self.act_display_or_registry(rng),
            1 => self.act_compositor(rng),
            2..=5 => self.act_surface(rng),
            6 => self.act_region(rng),
            7 | 8 => self.act_subsurface(rng),
            9 | 10 => self.act_shm(rng),
            11 => self.act_shm_fd_mutate(rng),
            12 => self.act_output(rng),
            13 | 14 => self.act_seat_and_devices(rng),
            15 | 16 => self.act_xdg_wm_and_positioner(rng),
            17 | 18 => self.act_xdg_surface(rng),
            19 | 20 => self.act_xdg_toplevel(rng),
            21 => self.act_xdg_popup(rng),
            22 => self.act_decoration(rng),
            23 => self.act_viewporter_and_frac_scale(rng),
            24 => self.act_data_device(rng),
            25 => self.act_text_input(rng),
            26 => self.act_surface_id_reuse_adversarial(rng),
            27 => self.act_single_pixel_buffer(rng),
            28 => self.act_presentation(rng),
            29 => self.act_pointer_constraints(rng),
            30 => self.act_region_subtract_storm(rng),
            _ => self.act_dmabuf(rng),
        }
    }

    /// A valid dma-buf `wl_buffer` of `w` by `h` (refused by the fuzz platform when `w` is odd);
    /// the client's id for `create_immed`, none for `create` (the server picks it).
    pub(crate) fn create_dmabuf_buffer(
        &mut self,
        dmabuf: u32,
        w: i32,
        h: i32,
        format: u32,
        immed: bool,
        rng: &mut Rng,
    ) -> Option<u32> {
        let params = self.create_u32(dmabuf, zwp_linux_dmabuf_v1::REQ_CREATE_PARAMS, rng);
        let d = make_fuzz_dmabuf((w * h * 4) as usize, !rng.chance(1, 6), rng.next_u8());
        self.send_enc_clean(wl_msg!(params, zwp_linux_buffer_params_v1::REQ_ADD; fd(HostFd::DmaBuf(d)), u32(0), u32(0), u32(w as u32 * 4), u32(0), u32(0)));
        let bid = immed.then(|| self.alloc_id(rng));
        match bid {
            Some(bid) => self.send_enc_clean(wl_msg!(params, zwp_linux_buffer_params_v1::REQ_CREATE_IMMED; u32(bid), i32(w), i32(h), u32(format), u32(0))),
            None => self.send_enc_clean(wl_msg!(params, zwp_linux_buffer_params_v1::REQ_CREATE; i32(w), i32(h), u32(format), u32(0))),
        }
        self.send0(params, zwp_linux_buffer_params_v1::REQ_DESTROY, rng);
        bid
    }

    /// `zwp_linux_dmabuf_v1` params, plane adds of guest dma-bufs or other fds, creates, and
    /// feedback, mostly valid; created buffers join the ones surfaces attach.
    fn act_dmabuf(&mut self, rng: &mut Rng) {
        let Some(&(dmabuf, ver)) = rng.choose(&self.obj.dmabufs) else {
            return;
        };
        let can_immed = ver >= zwp_linux_dmabuf_v1::CREATE_IMMED_SINCE_VERSION;
        match rng.gen_usize(8) {
            0 | 1 if self.obj.buffers.len() < 16 => {
                let w = rng.pick(&[2i32, 3, 4, 16, 32, 64]);
                let h = rng.pick(&[1i32, 4, 16, 32]);
                let format = rng.pick(&FORMATS);
                let immed = can_immed && rng.chance(3, 4);
                if let Some(bid) = self.create_dmabuf_buffer(dmabuf, w, h, format, immed, rng) {
                    self.obj.buffers.push(bid);
                }
            }
            2 if self.obj.dmabuf_params.len() < 8 => {
                let id = self.create_u32(dmabuf, zwp_linux_dmabuf_v1::REQ_CREATE_PARAMS, rng);
                self.obj.dmabuf_params.push(id);
            }
            3 | 4 => {
                let Some(params) = self.pick_or_bad(rng, &self.obj.dmabuf_params) else {
                    return;
                };
                let (w, h) = (
                    rng.pick(&[1u32, 4, 16, 32, 64]),
                    rng.pick(&[1u32, 4, 16, 32]),
                );
                let size = (w * 4 * h) as usize + if rng.gen_bool() { 0 } else { 4096 };
                let fd = if rng.chance(1, 8) {
                    make_fuzz_host_fd(rng.gen_usize(6))
                } else {
                    HostFd::DmaBuf(make_fuzz_dmabuf(size, !rng.chance(1, 6), rng.next_u8()))
                };
                let (plane, offset, stride, modifier) = if rng.chance(1, 10) {
                    (
                        rng.boundary_u32() % 5,
                        rng.boundary_u32(),
                        rng.boundary_u32(),
                        rng.pick(&[0u64, DRM_FORMAT_MOD_INVALID, u64::MAX]),
                    )
                } else {
                    (0, 0, w * 4, 0)
                };
                self.send_enc(
                    wl_msg!(params, zwp_linux_buffer_params_v1::REQ_ADD; fd(fd), u32(plane), u32(offset), u32(stride), u32((modifier >> 32) as u32), u32(modifier as u32)),
                    rng,
                );
                if rng.gen_bool() {
                    let format = if rng.chance(1, 10) {
                        rng.boundary_u32()
                    } else {
                        rng.pick(&FORMATS)
                    };
                    let (cw, ch) = if rng.chance(1, 10) {
                        (rng.boundary_i32(), rng.boundary_i32())
                    } else {
                        (w as i32, h as i32)
                    };
                    let flags = if rng.chance(1, 10) { 1 } else { 0 };
                    let use_immed =
                        (can_immed && rng.gen_bool()) || (!can_immed && rng.chance(1, 20));
                    if use_immed {
                        let bid = self.alloc_id(rng);
                        self.send_enc(
                            wl_msg!(params, zwp_linux_buffer_params_v1::REQ_CREATE_IMMED; u32(bid), i32(cw), i32(ch), u32(format), u32(flags)),
                            rng,
                        );
                        if self.obj.buffers.len() < 16 {
                            self.obj.buffers.push(bid);
                        }
                    } else {
                        self.send_enc(
                            wl_msg!(params, zwp_linux_buffer_params_v1::REQ_CREATE; i32(cw), i32(ch), u32(format), u32(flags)),
                            rng,
                        );
                    }
                }
            }
            5 if !self.obj.dmabuf_params.is_empty() => {
                let idx = rng.gen_usize(self.obj.dmabuf_params.len());
                let id = self.obj.dmabuf_params.remove(idx);
                self.send0(id, zwp_linux_buffer_params_v1::REQ_DESTROY, rng);
            }
            6 if self.obj.dmabuf_feedbacks.len() < 4 && (ver >= 4 || rng.chance(1, 20)) => {
                let id = if let Some(&sid) = rng.choose(&self.obj.surfaces)
                    && rng.gen_bool()
                {
                    self.create_u32_arg(
                        dmabuf,
                        zwp_linux_dmabuf_v1::REQ_GET_SURFACE_FEEDBACK,
                        sid,
                        rng,
                    )
                } else {
                    self.create_u32(dmabuf, zwp_linux_dmabuf_v1::REQ_GET_DEFAULT_FEEDBACK, rng)
                };
                self.obj.dmabuf_feedbacks.push(id);
            }
            _ => {
                if let Some(id) = self.obj.dmabuf_feedbacks.pop() {
                    self.send0(id, zwp_linux_dmabuf_feedback_v1::REQ_DESTROY, rng);
                } else if rng.chance(1, 20) {
                    self.send0(dmabuf, zwp_linux_dmabuf_v1::REQ_DESTROY, rng);
                    self.obj.dmabufs.retain(|&(x, _)| x != dmabuf);
                }
            }
        }
    }

    fn act_display_or_registry(&mut self, rng: &mut Rng) {
        match rng.gen_usize(3) {
            0 => {
                let _ = self.create_u32(WL_DISPLAY_ID, wl_display::REQ_SYNC, rng);
            }
            1 if self.obj.registries.len() < 4 => {
                let reg = self.create_u32(WL_DISPLAY_ID, wl_display::REQ_GET_REGISTRY, rng);
                self.obj.registries.push(reg);
            }
            _ => {
                let Some(&reg) = rng.choose(&self.obj.registries) else {
                    return;
                };
                let g = rng.choose(GLOBALS).unwrap();
                let ver = if rng.chance(1, 20) {
                    rng.boundary_u32()
                } else {
                    1 + (rng.next_u32() % g.version)
                };
                let id = self.alloc_id(rng);
                self.send_enc(
                    wl_msg!(reg, wl_registry::REQ_BIND; u32(g.name as u32), string(g.interface), u32(ver), u32(id)),
                    rng,
                );
                if (1..=g.version).contains(&ver) {
                    self.obj.record_global(g.interface, id, 4);
                }
            }
        }
    }

    fn act_compositor(&mut self, rng: &mut Rng) {
        let Some(&comp_id) = rng.choose(&self.obj.compositors) else {
            return;
        };
        if rng.gen_bool() && self.obj.surfaces.len() < 16 {
            let sid = self.create_u32(comp_id, wl_compositor::REQ_CREATE_SURFACE, rng);
            self.obj.surfaces.push(sid);
        } else if self.obj.regions.len() < 12 {
            let rid = self.create_u32(comp_id, wl_compositor::REQ_CREATE_REGION, rng);
            self.obj.regions.push(rid);
        }
    }

    fn act_surface(&mut self, rng: &mut Rng) {
        let Some(&sid) = rng.choose(&self.obj.surfaces) else {
            return;
        };
        match rng.gen_usize(11) {
            0 | 1 => {
                let buf = if rng.chance(1, 5) || self.obj.buffers.is_empty() {
                    0
                } else {
                    self.pick_or_bad(rng, &self.obj.buffers).unwrap_or(0)
                };
                let (ox, oy) = if rng.chance(1, 20) {
                    (rng.boundary_i32(), rng.boundary_i32())
                } else {
                    (0, 0)
                };
                self.send_enc(
                    wl_msg!(sid, wl_surface::REQ_ATTACH; u32(buf), i32(ox), i32(oy)),
                    rng,
                );
            }
            2 => {
                let op = if rng.gen_bool() {
                    wl_surface::REQ_DAMAGE
                } else {
                    wl_surface::REQ_DAMAGE_BUFFER
                };
                self.send_boundary_i32_4(sid, op, rng);
            }
            3 => {
                let _ = self.create_u32(sid, wl_surface::REQ_FRAME, rng);
            }
            4 => {
                let op = if rng.gen_bool() {
                    wl_surface::REQ_SET_OPAQUE_REGION
                } else {
                    wl_surface::REQ_SET_INPUT_REGION
                };
                let reg = if rng.gen_bool() {
                    0
                } else {
                    rng.choose(&self.obj.regions).copied().unwrap_or(0)
                };
                self.send_u32(sid, op, reg, rng);
            }
            5 => {
                let t = if rng.chance(1, 15) {
                    rng.boundary_i32()
                } else {
                    rng.gen_i32_range(0, 7)
                };
                self.send_enc(
                    wl_msg!(sid, wl_surface::REQ_SET_BUFFER_TRANSFORM; i32(t)),
                    rng,
                );
            }
            6 => {
                let s = if rng.chance(1, 15) {
                    rng.boundary_i32()
                } else {
                    rng.pick(&[1, 2, 4])
                };
                self.send_enc(wl_msg!(sid, wl_surface::REQ_SET_BUFFER_SCALE; i32(s)), rng);
            }
            7 => self.send_boundary_i32_2(sid, wl_surface::REQ_OFFSET, rng),
            8 | 9 => self.send0(sid, wl_surface::REQ_COMMIT, rng),
            _ if self.obj.surfaces.len() > 2 || rng.chance(1, 10) => {
                self.send0(sid, wl_surface::REQ_DESTROY, rng);
                self.obj.surfaces.retain(|&x| x != sid);
            }
            _ => {}
        }
    }

    fn act_region(&mut self, rng: &mut Rng) {
        let Some(&rid) = rng.choose(&self.obj.regions) else {
            return;
        };
        match rng.gen_usize(5) {
            0..=3 => {
                let op = if rng.gen_bool() {
                    wl_region::REQ_ADD
                } else {
                    wl_region::REQ_SUBTRACT
                };
                self.send_boundary_i32_4(rid, op, rng);
            }
            _ => {
                self.send0(rid, wl_region::REQ_DESTROY, rng);
                self.obj.regions.retain(|&x| x != rid);
            }
        }
    }

    fn act_subsurface(&mut self, rng: &mut Rng) {
        if (self.obj.subsurfaces.is_empty() || rng.chance(1, 3))
            && self.obj.subsurfaces.len() < 12
            && let Some(&sc) = rng.choose(&self.obj.subcompositors)
            && self.obj.surfaces.len() >= 2
        {
            let s1 = *rng.choose(&self.obj.surfaces).unwrap();
            let s2 = *rng.choose(&self.obj.surfaces).unwrap();
            let sub_id = self.alloc_id(rng);
            self.send_enc(
                wl_msg!(sc, wl_subcompositor::REQ_GET_SUBSURFACE; u32(sub_id), u32(s1), u32(s2)),
                rng,
            );
            self.obj.subsurfaces.push(sub_id);
            return;
        }
        let Some(&sub_id) = rng.choose(&self.obj.subsurfaces) else {
            return;
        };
        match rng.gen_usize(6) {
            0 | 1 => self.send_boundary_i32_2(sub_id, wl_subsurface::REQ_SET_POSITION, rng),
            2 => {
                if let Some(&sib) = rng.choose(&self.obj.surfaces) {
                    let op = if rng.gen_bool() {
                        wl_subsurface::REQ_PLACE_ABOVE
                    } else {
                        wl_subsurface::REQ_PLACE_BELOW
                    };
                    self.send_u32(sub_id, op, sib, rng);
                }
            }
            3 => self.send0(sub_id, wl_subsurface::REQ_SET_SYNC, rng),
            4 => self.send0(sub_id, wl_subsurface::REQ_SET_DESYNC, rng),
            _ => {
                self.send0(sub_id, wl_subsurface::REQ_DESTROY, rng);
                self.obj.subsurfaces.retain(|&x| x != sub_id);
            }
        }
    }

    fn act_shm(&mut self, rng: &mut Rng) {
        match rng.gen_usize(5) {
            0 if self.obj.pools.len() < 8 => {
                let Some(&shm_id) = rng.choose(&self.obj.shms) else {
                    return;
                };
                if rng.chance(1, 15) {
                    let pid = self.alloc_id(rng);
                    let fd = make_fuzz_host_fd(rng.gen_usize(6));
                    let sz = rng.boundary_i32();
                    self.send_enc(
                        wl_msg!(shm_id, wl_shm::REQ_CREATE_POOL; u32(pid), fd(fd), i32(sz)),
                        rng,
                    );
                    return;
                }
                let seal = rng.gen_bool();
                let size = rng.pick(&[4096usize, 16384, 65536]);
                let bgra = [rng.next_u8(), rng.next_u8(), rng.next_u8(), rng.next_u8()];
                let fd = make_memfd(size, bgra, seal);
                let dup = appine_hal::dup_owned(fd.as_raw_fd()).unwrap();
                let pid = self.alloc_id(rng);
                self.send_enc(
                    wl_msg!(shm_id, wl_shm::REQ_CREATE_POOL; u32(pid), fd(HostFd::Memfd(dup)), i32(size as i32)),
                    rng,
                );
                self.obj.pools.push(TrackedPool {
                    id: pid,
                    fd,
                    size,
                    sealed: seal,
                });
            }
            1 | 2 if self.obj.buffers.len() < 16 => {
                let Some(pool) = rng.choose(&self.obj.pools) else {
                    return;
                };
                let (pool_id, pool_size) = (pool.id, pool.size);
                let (off, w, h, stride, fmt) = if rng.chance(1, 12) {
                    (
                        rng.boundary_i32(),
                        rng.boundary_i32(),
                        rng.boundary_i32(),
                        rng.boundary_i32(),
                        rng.boundary_u32(),
                    )
                } else {
                    let w = rng.pick(&[1i32, 4, 16, 32, 64]);
                    let h = rng.pick(&[1i32, 4, 16, 32, 64]);
                    let stride = w * 4 + if rng.gen_bool() { 0 } else { 16 };
                    if (stride * h) as usize > pool_size {
                        return;
                    }
                    let fmt = if rng.gen_bool() {
                        wl_shm::FORMAT_ARGB8888
                    } else {
                        wl_shm::FORMAT_XRGB8888
                    };
                    (0, w, h, stride, fmt)
                };
                let bid = self.alloc_id(rng);
                self.send_enc(
                    wl_msg!(pool_id, wl_shm_pool::REQ_CREATE_BUFFER; u32(bid), i32(off), i32(w), i32(h), i32(stride), u32(fmt)),
                    rng,
                );
                self.obj.buffers.push(bid);
            }
            3 if !self.obj.pools.is_empty() => {
                let idx = rng.gen_usize(self.obj.pools.len());
                let (pool_id, cur_size) = (self.obj.pools[idx].id, self.obj.pools[idx].size);
                let new_size = if rng.chance(1, 10) {
                    rng.boundary_i32()
                } else if cur_size < 131_072 {
                    let grown = cur_size + 4096;
                    if !self.obj.pools[idx].sealed {
                        ftruncate_fd(&self.obj.pools[idx].fd, grown);
                        self.obj.pools[idx].size = grown;
                    }
                    grown as i32
                } else {
                    cur_size as i32
                };
                self.send_enc(
                    wl_msg!(pool_id, wl_shm_pool::REQ_RESIZE; i32(new_size)),
                    rng,
                );
            }
            _ => {
                if rng.gen_bool() && !self.obj.buffers.is_empty() {
                    let idx = rng.gen_usize(self.obj.buffers.len());
                    let bid = self.obj.buffers.remove(idx);
                    self.send0(bid, wl_buffer::REQ_DESTROY, rng);
                } else if self.obj.pools.len() > 1 {
                    let idx = rng.gen_usize(self.obj.pools.len());
                    let pool = self.obj.pools.remove(idx);
                    self.send0(pool.id, wl_shm_pool::REQ_DESTROY, rng);
                }
            }
        }
    }

    /// Shrinks an unsealed backing memfd via `ftruncate` mid-flight to test `SIGBUS` defense.
    fn act_shm_fd_mutate(&mut self, rng: &mut Rng) {
        let unsealed: Vec<usize> = self
            .obj
            .pools
            .iter()
            .enumerate()
            .filter_map(|(i, p)| (!p.sealed).then_some(i))
            .collect();
        if let Some(&idx) = rng.choose(&unsealed) {
            let new_len = match rng.gen_usize(3) {
                0 => 0,
                1 => 16,
                _ => self.obj.pools[idx].size / 2,
            };
            ftruncate_fd(&self.obj.pools[idx].fd, new_len);
            self.obj.pools[idx].size = new_len;
        }
    }

    fn act_output(&mut self, rng: &mut Rng) {
        if (self.obj.outputs.len() > 1 || rng.chance(1, 8))
            && let Some(oid) = self.obj.outputs.pop()
        {
            self.send0(oid, wl_output::REQ_RELEASE, rng);
        }
    }

    fn act_seat_and_devices(&mut self, rng: &mut Rng) {
        match rng.gen_usize(7) {
            0 if self.obj.pointers.len() < 4 => {
                if let Some(&seat) = rng.choose(&self.obj.seats) {
                    let id = self.create_u32(seat, wl_seat::REQ_GET_POINTER, rng);
                    self.obj.pointers.push(id);
                }
            }
            1 if self.obj.keyboards.len() < 3 => {
                if let Some(&seat) = rng.choose(&self.obj.seats) {
                    let id = self.create_u32(seat, wl_seat::REQ_GET_KEYBOARD, rng);
                    self.obj.keyboards.push(id);
                }
            }
            2 if self.obj.touches.len() < 4 => {
                if let Some(&seat) = rng.choose(&self.obj.seats) {
                    let id = self.create_u32(seat, wl_seat::REQ_GET_TOUCH, rng);
                    self.obj.touches.push(id);
                }
            }
            3 | 4 => {
                if let Some(&ptr) = rng.choose(&self.obj.pointers) {
                    let surf = if rng.gen_bool() {
                        0
                    } else {
                        rng.choose(&self.obj.surfaces).copied().unwrap_or(0)
                    };
                    let (serial, hx, hy) = (rng.next_u32(), rng.boundary_i32(), rng.boundary_i32());
                    self.send_enc(
                        wl_msg!(ptr, wl_pointer::REQ_SET_CURSOR; u32(serial), u32(surf), i32(hx), i32(hy)),
                        rng,
                    );
                }
            }
            5 => match rng.gen_usize(3) {
                0 => {
                    if let Some(id) = self.obj.pointers.pop() {
                        self.send0(id, wl_pointer::REQ_RELEASE, rng);
                    }
                }
                1 => {
                    if let Some(id) = self.obj.keyboards.pop() {
                        self.send0(id, wl_keyboard::REQ_RELEASE, rng);
                    }
                }
                _ => {
                    if let Some(id) = self.obj.touches.pop() {
                        self.send0(id, wl_touch::REQ_RELEASE, rng);
                    }
                }
            },
            _ if self.obj.seats.len() > 1 => {
                let id = self.obj.seats.pop().unwrap();
                self.send0(id, wl_seat::REQ_RELEASE, rng);
            }
            _ => {}
        }
    }

    fn act_xdg_wm_and_positioner(&mut self, rng: &mut Rng) {
        match rng.gen_usize(4) {
            0 if self.obj.positioners.len() < 8 => {
                if let Some(&wm) = rng.choose(&self.obj.wm_bases) {
                    let pid = self.create_u32(wm, xdg_wm_base::REQ_CREATE_POSITIONER, rng);
                    self.obj.positioners.push(pid);

                    let dim = |r: &mut Rng| {
                        if r.chance(1, 4) {
                            r.boundary_i32().max(1)
                        } else {
                            r.gen_i32_range(1, 200)
                        }
                    };
                    let (w, h) = (dim(rng), dim(rng));
                    self.send_i32_2(pid, xdg_positioner::REQ_SET_SIZE, w, h, rng);
                    let (ax, ay) = (rng.boundary_i32(), rng.boundary_i32());
                    let (aw, ah) = (rng.boundary_i32().max(0), rng.boundary_i32().max(0));
                    self.send_enc(
                        wl_msg!(pid, xdg_positioner::REQ_SET_ANCHOR_RECT; i32(ax), i32(ay), i32(aw), i32(ah)),
                        rng,
                    );
                }
            }
            1 if self.obj.xdg_surfaces.len() < 12 => {
                if let (Some(&wm), Some(&surf)) = (
                    rng.choose(&self.obj.wm_bases),
                    rng.choose(&self.obj.surfaces),
                ) {
                    let xid = self.create_u32_arg(wm, xdg_wm_base::REQ_GET_XDG_SURFACE, surf, rng);
                    self.obj.xdg_surfaces.push(xid);
                }
            }
            2 => {
                if let Some(&wm) = rng.choose(&self.obj.wm_bases) {
                    let serial = rng.next_u32();
                    self.send_u32(wm, xdg_wm_base::REQ_PONG, serial, rng);
                }
            }
            _ => self.act_xdg_positioner_mut(rng),
        }
    }

    fn act_xdg_positioner_mut(&mut self, rng: &mut Rng) {
        let Some(&pid) = rng.choose(&self.obj.positioners) else {
            return;
        };
        let enum_or_bad = |r: &mut Rng| {
            if r.chance(1, 10) {
                r.boundary_u32()
            } else {
                r.gen_usize(9) as u32
            }
        };
        match rng.gen_usize(10) {
            0 => self.send_boundary_i32_2(pid, xdg_positioner::REQ_SET_SIZE, rng),
            1 => self.send_boundary_i32_4(pid, xdg_positioner::REQ_SET_ANCHOR_RECT, rng),
            2 => {
                let a = enum_or_bad(rng);
                self.send_u32(pid, xdg_positioner::REQ_SET_ANCHOR, a, rng);
            }
            3 => {
                let g = enum_or_bad(rng);
                self.send_u32(pid, xdg_positioner::REQ_SET_GRAVITY, g, rng);
            }
            4 => {
                let adj = rng.next_u32() & 0x3f;
                self.send_u32(pid, xdg_positioner::REQ_SET_CONSTRAINT_ADJUSTMENT, adj, rng);
            }
            5 => self.send_boundary_i32_2(pid, xdg_positioner::REQ_SET_OFFSET, rng),
            6 => self.send0(pid, xdg_positioner::REQ_SET_REACTIVE, rng),
            7 => self.send_boundary_i32_2(pid, xdg_positioner::REQ_SET_PARENT_SIZE, rng),
            8 => {
                let serial = rng.next_u32();
                self.send_u32(pid, xdg_positioner::REQ_SET_PARENT_CONFIGURE, serial, rng);
            }
            _ => {
                self.send0(pid, xdg_positioner::REQ_DESTROY, rng);
                self.obj.positioners.retain(|&x| x != pid);
            }
        }
    }

    fn act_xdg_surface(&mut self, rng: &mut Rng) {
        let Some(&xid) = rng.choose(&self.obj.xdg_surfaces) else {
            return;
        };
        match rng.gen_usize(5) {
            0 if self.obj.toplevels.len() < 8 => {
                let tl = self.create_u32(xid, xdg_surface::REQ_GET_TOPLEVEL, rng);
                self.obj.toplevels.push(tl);
            }
            1 if self.obj.popups.len() < 8 && !self.obj.positioners.is_empty() => {
                let parent = *rng.choose(&self.obj.xdg_surfaces).unwrap();
                let pos = *rng.choose(&self.obj.positioners).unwrap();
                let pop = self.alloc_id(rng);
                self.send_enc(
                    wl_msg!(xid, xdg_surface::REQ_GET_POPUP; u32(pop), u32(parent), u32(pos)),
                    rng,
                );
                self.obj.popups.push(pop);
            }
            2 => {
                let dim = |r: &mut Rng| {
                    if r.chance(1, 10) {
                        r.boundary_i32()
                    } else {
                        r.boundary_i32().max(1)
                    }
                };
                let (x, y, w, h) = (rng.boundary_i32(), rng.boundary_i32(), dim(rng), dim(rng));
                self.send_enc(
                    wl_msg!(xid, xdg_surface::REQ_SET_WINDOW_GEOMETRY; i32(x), i32(y), i32(w), i32(h)),
                    rng,
                );
            }
            3 => {
                let serial = self
                    .obj
                    .xdg_serials
                    .get_mut(&xid)
                    .and_then(|q| q.pop_front())
                    .unwrap_or_else(|| rng.boundary_u32());
                self.send_u32(xid, xdg_surface::REQ_ACK_CONFIGURE, serial, rng);
            }
            _ => {
                self.send0(xid, xdg_surface::REQ_DESTROY, rng);
                self.obj.xdg_surfaces.retain(|&x| x != xid);
                self.obj.xdg_serials.remove(&xid);
            }
        }
    }

    fn act_xdg_toplevel(&mut self, rng: &mut Rng) {
        let Some(&tl) = rng.choose(&self.obj.toplevels) else {
            return;
        };
        let seat = self.obj.seats.first().copied().unwrap_or(0);
        match rng.gen_usize(12) {
            0 => {
                let parent = if rng.gen_bool() {
                    0
                } else {
                    rng.choose(&self.obj.toplevels).copied().unwrap_or(0)
                };
                self.send_u32(tl, xdg_toplevel::REQ_SET_PARENT, parent, rng);
            }
            1 => {
                let s = rng.gen_string(128);
                self.send_enc(wl_msg!(tl, xdg_toplevel::REQ_SET_TITLE; string(&s)), rng);
            }
            2 => {
                let s = rng.gen_string(64);
                self.send_enc(wl_msg!(tl, xdg_toplevel::REQ_SET_APP_ID; string(&s)), rng);
            }
            3 => {
                let (serial, x, y) = (rng.next_u32(), rng.boundary_i32(), rng.boundary_i32());
                self.send_enc(
                    wl_msg!(tl, xdg_toplevel::REQ_SHOW_WINDOW_MENU; u32(seat), u32(serial), i32(x), i32(y)),
                    rng,
                );
            }
            4 => {
                let serial = rng.next_u32();
                self.send_u32_2(tl, xdg_toplevel::REQ_MOVE, seat, serial, rng);
            }
            5 => {
                let (serial, edges) = (rng.next_u32(), rng.next_u32());
                self.send_enc(
                    wl_msg!(tl, xdg_toplevel::REQ_RESIZE; u32(seat), u32(serial), u32(edges)),
                    rng,
                );
            }
            6 => {
                let op = if rng.gen_bool() {
                    xdg_toplevel::REQ_SET_MAX_SIZE
                } else {
                    xdg_toplevel::REQ_SET_MIN_SIZE
                };
                self.send_boundary_i32_2(tl, op, rng);
            }
            7 => self.send0(tl, xdg_toplevel::REQ_SET_MAXIMIZED, rng),
            8 => self.send0(tl, xdg_toplevel::REQ_UNSET_MAXIMIZED, rng),
            9 => {
                let out = self.obj.outputs.first().copied().unwrap_or(0);
                self.send_u32(tl, xdg_toplevel::REQ_SET_FULLSCREEN, out, rng);
            }
            10 => self.send0(tl, xdg_toplevel::REQ_UNSET_FULLSCREEN, rng),
            _ if rng.gen_bool() => self.send0(tl, xdg_toplevel::REQ_SET_MINIMIZED, rng),
            _ => {
                self.send0(tl, xdg_toplevel::REQ_DESTROY, rng);
                self.obj.toplevels.retain(|&x| x != tl);
            }
        }
    }

    fn act_xdg_popup(&mut self, rng: &mut Rng) {
        let Some(&pop) = rng.choose(&self.obj.popups) else {
            return;
        };
        match rng.gen_usize(3) {
            0 => {
                let seat = self.obj.seats.first().copied().unwrap_or(0);
                let serial = rng.next_u32();
                self.send_u32_2(pop, xdg_popup::REQ_GRAB, seat, serial, rng);
            }
            1 => {
                if let Some(&pos) = rng.choose(&self.obj.positioners) {
                    let token = rng.next_u32();
                    self.send_u32_2(pop, xdg_popup::REQ_REPOSITION, pos, token, rng);
                }
            }
            _ => {
                self.send0(pop, xdg_popup::REQ_DESTROY, rng);
                self.obj.popups.retain(|&x| x != pop);
            }
        }
    }

    fn act_decoration(&mut self, rng: &mut Rng) {
        if (self.obj.decorations.is_empty() || rng.gen_bool())
            && self.obj.decorations.len() < 6
            && let (Some(&mgr), Some(&tl)) = (
                rng.choose(&self.obj.dec_mgrs),
                rng.choose(&self.obj.toplevels),
            )
        {
            let did = self.create_u32_arg(
                mgr,
                zxdg_decoration_manager_v1::REQ_GET_TOPLEVEL_DECORATION,
                tl,
                rng,
            );
            self.obj.decorations.push(did);
            return;
        }
        let Some(&did) = rng.choose(&self.obj.decorations) else {
            return;
        };
        match rng.gen_usize(3) {
            0 => {
                let mode = if rng.chance(1, 10) {
                    rng.boundary_u32()
                } else if rng.gen_bool() {
                    zxdg_toplevel_decoration_v1::MODE_CLIENT_SIDE
                } else {
                    zxdg_toplevel_decoration_v1::MODE_SERVER_SIDE
                };
                self.send_u32(did, zxdg_toplevel_decoration_v1::REQ_SET_MODE, mode, rng);
            }
            1 => self.send0(did, zxdg_toplevel_decoration_v1::REQ_UNSET_MODE, rng),
            _ => {
                self.send0(did, zxdg_toplevel_decoration_v1::REQ_DESTROY, rng);
                self.obj.decorations.retain(|&x| x != did);
            }
        }
    }

    fn act_viewporter_and_frac_scale(&mut self, rng: &mut Rng) {
        match rng.gen_usize(5) {
            0 if self.obj.viewports.len() < 8 => {
                if let (Some(&vm), Some(&surf)) = (
                    rng.choose(&self.obj.viewporters),
                    rng.choose(&self.obj.surfaces),
                ) {
                    let vid = self.create_u32_arg(vm, wp_viewporter::REQ_GET_VIEWPORT, surf, rng);
                    self.obj.viewports.push(vid);
                }
            }
            1 => {
                if let Some(&vid) = rng.choose(&self.obj.viewports) {
                    let [x, y, w, h] = match rng.gen_usize(4) {
                        0 => [Fixed::from_i32(-1); 4],
                        1 => [
                            Fixed::from_f64(0.5),
                            Fixed::from_f64(0.5),
                            Fixed::from_f64(15.5),
                            Fixed::from_f64(15.5),
                        ],
                        2 => [
                            Fixed::from_i32(0),
                            Fixed::from_i32(0),
                            Fixed::from_i32(16),
                            Fixed::from_i32(16),
                        ],
                        _ => std::array::from_fn(|_| Fixed(rng.boundary_i32())),
                    };
                    self.send_enc(
                        wl_msg!(vid, wp_viewport::REQ_SET_SOURCE; fixed(x), fixed(y), fixed(w), fixed(h)),
                        rng,
                    );
                }
            }
            2 => {
                if let Some(&vid) = rng.choose(&self.obj.viewports) {
                    let (w, h) = match rng.gen_usize(4) {
                        0 => (-1, -1),
                        1 => (rng.gen_i32_range(1, 300), rng.gen_i32_range(1, 300)),
                        2 => (i32::MAX, i32::MAX),
                        _ => (rng.boundary_i32(), rng.boundary_i32()),
                    };
                    self.send_i32_2(vid, wp_viewport::REQ_SET_DESTINATION, w, h, rng);
                }
            }
            3 => {
                if let Some(&vid) = rng.choose(&self.obj.viewports) {
                    self.send0(vid, wp_viewport::REQ_DESTROY, rng);
                    self.obj.viewports.retain(|&x| x != vid);
                }
            }
            _ => {
                if (self.obj.frac_scales.is_empty() || rng.gen_bool())
                    && self.obj.frac_scales.len() < 8
                {
                    if let (Some(&fm), Some(&surf)) = (
                        rng.choose(&self.obj.fs_mgrs),
                        rng.choose(&self.obj.surfaces),
                    ) {
                        let fid = self.create_u32_arg(
                            fm,
                            wp_fractional_scale_manager_v1::REQ_GET_FRACTIONAL_SCALE,
                            surf,
                            rng,
                        );
                        self.obj.frac_scales.push(fid);
                    }
                } else if let Some(fid) = self.obj.frac_scales.pop() {
                    self.send0(fid, wp_fractional_scale_v1::REQ_DESTROY, rng);
                }
            }
        }
    }

    fn act_data_device(&mut self, rng: &mut Rng) {
        match rng.gen_usize(8) {
            0 if self.obj.data_devices.len() < 3 => {
                if let (Some(&mgr), Some(&seat)) =
                    (rng.choose(&self.obj.dd_mgrs), rng.choose(&self.obj.seats))
                {
                    let did = self.create_u32_arg(
                        mgr,
                        wl_data_device_manager::REQ_GET_DATA_DEVICE,
                        seat,
                        rng,
                    );
                    self.obj.data_devices.push(did);
                }
            }
            1 if self.obj.data_sources.len() < 6 => {
                if let Some(&mgr) = rng.choose(&self.obj.dd_mgrs) {
                    let sid =
                        self.create_u32(mgr, wl_data_device_manager::REQ_CREATE_DATA_SOURCE, rng);
                    self.obj.data_sources.push(sid);
                }
            }
            2 => {
                if let Some(&src) = rng.choose(&self.obj.data_sources) {
                    let mime = match rng.gen_usize(4) {
                        0 => "text/plain;charset=utf-8".to_owned(),
                        1 => "UTF8_STRING".to_owned(),
                        2 => "application/x-fuzz".to_owned(),
                        _ => rng.gen_string(96),
                    };
                    self.send_enc(wl_msg!(src, wl_data_source::REQ_OFFER; string(&mime)), rng);
                }
            }
            3 => {
                if let Some(&dev) = rng.choose(&self.obj.data_devices) {
                    let src = if rng.gen_bool() {
                        0
                    } else {
                        rng.choose(&self.obj.data_sources).copied().unwrap_or(0)
                    };
                    let serial = rng.next_u32();
                    self.send_u32_2(dev, wl_data_device::REQ_SET_SELECTION, src, serial, rng);
                }
            }
            4 => {
                if let Some(&dev) = rng.choose(&self.obj.data_devices) {
                    let src = self.obj.data_sources.first().copied().unwrap_or(0);
                    let orig = self.obj.surfaces.first().copied().unwrap_or(0);
                    let serial = rng.next_u32();
                    self.send_enc(
                        wl_msg!(dev, wl_data_device::REQ_START_DRAG; u32(src), u32(orig), u32(0), u32(serial)),
                        rng,
                    );
                }
            }
            5 => {
                if let Some(&offer) = rng.choose(&self.obj.data_offers) {
                    match rng.gen_usize(4) {
                        0 => {
                            let serial = rng.next_u32();
                            let mime = rng.gen_bool().then_some("text/plain;charset=utf-8");
                            self.send_enc(
                                wl_msg!(offer, wl_data_offer::REQ_ACCEPT; u32(serial), opt_string(mime)),
                                rng,
                            );
                        }
                        1 => {
                            let kind = if rng.gen_bool() { 5 } else { rng.gen_usize(6) };
                            self.send_enc(
                                wl_msg!(offer, wl_data_offer::REQ_RECEIVE; string("text/plain;charset=utf-8"), fd(make_fuzz_host_fd(kind))),
                                rng,
                            );
                        }
                        2 => self.send0(offer, wl_data_offer::REQ_FINISH, rng),
                        _ => {
                            self.send0(offer, wl_data_offer::REQ_DESTROY, rng);
                            self.obj.data_offers.retain(|&x| x != offer);
                        }
                    }
                }
            }
            6 => {
                if let Some(src) = self.obj.data_sources.pop() {
                    self.send0(src, wl_data_source::REQ_DESTROY, rng);
                }
            }
            _ => {
                if let Some(dev) = self.obj.data_devices.pop() {
                    self.send0(dev, wl_data_device::REQ_RELEASE, rng);
                }
            }
        }
    }

    fn act_text_input(&mut self, rng: &mut Rng) {
        if (self.obj.text_inputs.is_empty() || rng.chance(1, 5))
            && self.obj.text_inputs.len() < 4
            && let (Some(&mgr), Some(&seat)) =
                (rng.choose(&self.obj.ti_mgrs), rng.choose(&self.obj.seats))
        {
            let tid = self.create_u32_arg(
                mgr,
                zwp_text_input_manager_v3::REQ_GET_TEXT_INPUT,
                seat,
                rng,
            );
            self.obj.text_inputs.push(tid);
            return;
        }
        let Some(&tid) = rng.choose(&self.obj.text_inputs) else {
            return;
        };
        match rng.gen_usize(8) {
            0 => self.send0(tid, zwp_text_input_v3::REQ_ENABLE, rng),
            1 => self.send0(tid, zwp_text_input_v3::REQ_DISABLE, rng),
            2 => {
                let s = rng.gen_string(96);
                let (cursor, anchor) = (rng.boundary_i32(), rng.boundary_i32());
                self.send_enc(
                    wl_msg!(tid, zwp_text_input_v3::REQ_SET_SURROUNDING_TEXT; string(&s), i32(cursor), i32(anchor)),
                    rng,
                );
            }
            3 => {
                let cause = rng.boundary_u32();
                self.send_u32(
                    tid,
                    zwp_text_input_v3::REQ_SET_TEXT_CHANGE_CAUSE,
                    cause,
                    rng,
                );
            }
            4 => {
                let (hint, purpose) = (rng.boundary_u32(), rng.boundary_u32());
                self.send_u32_2(
                    tid,
                    zwp_text_input_v3::REQ_SET_CONTENT_TYPE,
                    hint,
                    purpose,
                    rng,
                );
            }
            5 => self.send_boundary_i32_4(tid, zwp_text_input_v3::REQ_SET_CURSOR_RECTANGLE, rng),
            6 => self.send0(tid, zwp_text_input_v3::REQ_COMMIT, rng),
            _ => {
                self.send0(tid, zwp_text_input_v3::REQ_DESTROY, rng);
                self.obj.text_inputs.retain(|&x| x != tid);
            }
        }
    }

    /// Destroys a `wl_surface` while role objects may still reference its ID, flushes for
    /// `delete_id`, and immediately reuses that exact protocol ID for a new `wl_surface`.
    fn act_surface_id_reuse_adversarial(&mut self, rng: &mut Rng) {
        let (Some(&comp_id), Some(&old_sid)) = (
            rng.choose(&self.obj.compositors),
            rng.choose(&self.obj.surfaces),
        ) else {
            return;
        };
        self.send_enc_clean(wl_msg!(old_sid, wl_surface::REQ_DESTROY));
        self.obj.surfaces.retain(|&x| x != old_sid);
        self.compositor.flush();
        self.drain_events(rng);
        if self.dead {
            return;
        }
        self.send_enc_clean(wl_msg!(comp_id, wl_compositor::REQ_CREATE_SURFACE; u32(old_sid)));
        self.obj.surfaces.push(old_sid);
        self.freed_ids.retain(|&x| x != old_sid);
    }

    /// Creates `wp_single_pixel_buffer_manager_v1` buffers with boundary channel values (tracked
    /// with the shm `wl_buffer`s so surface actions attach them), and occasionally destroys the
    /// manager.
    fn act_single_pixel_buffer(&mut self, rng: &mut Rng) {
        let Some(&mgr) = rng.choose(&self.obj.single_pixel_mgrs) else {
            return;
        };
        if rng.chance(1, 12) {
            self.send0(mgr, wp_single_pixel_buffer_manager_v1::REQ_DESTROY, rng);
            self.obj.single_pixel_mgrs.retain(|&x| x != mgr);
            return;
        }
        let id = self.alloc_id(rng);
        let [r, g, b, a] = std::array::from_fn(|_| rng.boundary_u32());
        self.send_enc(
            wl_msg!(mgr, wp_single_pixel_buffer_manager_v1::REQ_CREATE_U32_RGBA_BUFFER; u32(id), u32(r), u32(g), u32(b), u32(a)),
            rng,
        );
        if self.obj.buffers.len() < 16 {
            self.obj.buffers.push(id);
        }
    }

    /// Requests `wp_presentation_feedback` for (possibly bogus) surfaces, optionally committing
    /// so feedback reaches the committed queue, and occasionally destroys the global object.
    fn act_presentation(&mut self, rng: &mut Rng) {
        let Some(&pres) = rng.choose(&self.obj.presentations) else {
            return;
        };
        if rng.chance(1, 12) {
            self.send0(pres, wp_presentation::REQ_DESTROY, rng);
            self.obj.presentations.retain(|&x| x != pres);
            return;
        }
        let Some(surf) = self.pick_or_bad(rng, &self.obj.surfaces) else {
            return;
        };
        for _ in 0..rng.gen_usize(3) + 1 {
            let fb = self.alloc_id(rng);
            self.send_u32_2(pres, wp_presentation::REQ_FEEDBACK, surf, fb, rng);
        }
        if rng.chance(2, 3) {
            self.send0(surf, wl_surface::REQ_COMMIT, rng);
        }
    }

    /// Locks or confines the pointer to (possibly bogus) surfaces with boundary regions and
    /// lifetimes, updates or destroys constraints, and creates or destroys relative pointers; host
    /// pointer operations then drive activation, confinement, and relative motion.
    fn act_pointer_constraints(&mut self, rng: &mut Rng) {
        match rng.gen_usize(5) {
            0 if self.obj.constraints.len() < 8 => {
                let (Some(&mgr), Some(surf), Some(ptr)) = (
                    rng.choose(&self.obj.constraint_mgrs),
                    self.pick_or_bad(rng, &self.obj.surfaces),
                    self.pick_or_bad(rng, &self.obj.pointers),
                ) else {
                    return;
                };
                let region = if rng.gen_bool() {
                    0
                } else {
                    self.pick_or_bad(rng, &self.obj.regions).unwrap_or(0)
                };
                let lifetime = if rng.chance(1, 10) {
                    rng.boundary_u32()
                } else {
                    rng.pick(&[
                        zwp_pointer_constraints_v1::LIFETIME_ONESHOT,
                        zwp_pointer_constraints_v1::LIFETIME_PERSISTENT,
                    ])
                };
                let lock = rng.gen_bool();
                let op = if lock {
                    zwp_pointer_constraints_v1::REQ_LOCK_POINTER
                } else {
                    zwp_pointer_constraints_v1::REQ_CONFINE_POINTER
                };
                let id = self.alloc_id(rng);
                self.send_enc(
                    wl_msg!(mgr, op; u32(id), u32(surf), u32(ptr), u32(region), u32(lifetime)),
                    rng,
                );
                self.obj.constraints.push((id, lock));
            }
            1 => {
                let Some(&(id, lock)) = rng.choose(&self.obj.constraints) else {
                    return;
                };
                if lock && rng.gen_bool() {
                    let (x, y) = (Fixed(rng.boundary_i32()), Fixed(rng.boundary_i32()));
                    self.send_enc(
                        wl_msg!(id, zwp_locked_pointer_v1::REQ_SET_CURSOR_POSITION_HINT; fixed(x), fixed(y)),
                        rng,
                    );
                } else {
                    let region = self.pick_or_bad(rng, &self.obj.regions).unwrap_or(0);
                    let op = if lock {
                        zwp_locked_pointer_v1::REQ_SET_REGION
                    } else {
                        zwp_confined_pointer_v1::REQ_SET_REGION
                    };
                    self.send_u32(id, op, region, rng);
                }
            }
            2 if !self.obj.constraints.is_empty() => {
                let idx = rng.gen_usize(self.obj.constraints.len());
                let (id, _) = self.obj.constraints.remove(idx);
                self.send0(id, zwp_locked_pointer_v1::REQ_DESTROY, rng);
            }
            3 if self.obj.relative_pointers.len() < 4 => {
                if let (Some(&mgr), Some(ptr)) = (
                    rng.choose(&self.obj.relative_pointer_mgrs),
                    self.pick_or_bad(rng, &self.obj.pointers),
                ) {
                    let id = self.create_u32_arg(
                        mgr,
                        zwp_relative_pointer_manager_v1::REQ_GET_RELATIVE_POINTER,
                        ptr,
                        rng,
                    );
                    self.obj.relative_pointers.push(id);
                }
            }
            _ => {
                if !self.obj.relative_pointers.is_empty() {
                    let idx = rng.gen_usize(self.obj.relative_pointers.len());
                    let id = self.obj.relative_pointers.remove(idx);
                    self.send0(id, zwp_relative_pointer_v1::REQ_DESTROY, rng);
                }
            }
        }
    }

    /// Repeatedly subtracts small rects from a `wl_region` to stress `MAX_REGION_RECTS`.
    fn act_region_subtract_storm(&mut self, rng: &mut Rng) {
        let Some(&comp_id) = rng.choose(&self.obj.compositors) else {
            return;
        };
        let rid = self.alloc_id(rng);
        self.send_enc_clean(wl_msg!(comp_id, wl_compositor::REQ_CREATE_REGION; u32(rid)));
        self.send_enc_clean(
            wl_msg!(rid, wl_region::REQ_ADD; i32(0), i32(0), i32(10_000), i32(10_000)),
        );
        for i in 0..14 {
            let p = 100 + i * 37;
            self.send_enc_clean(
                wl_msg!(rid, wl_region::REQ_SUBTRACT; i32(p), i32(p), i32(10), i32(10)),
            );
        }
        self.send_enc_clean(wl_msg!(rid, wl_region::REQ_DESTROY));
    }
}
