//! Virtual ALSA control device (`/dev/snd/controlC0`).

use std::cell::Cell;
use std::rc::Rc;
use std::sync::Arc;

use super::*;
use crate::audio::{
    AudioCard, ControlEvents, CtlEvent, Direction, MAX_CAPTURE_SUBSTREAMS, MAX_PLAYBACK_SUBSTREAMS,
};
use crate::errno::Errno;
use crate::kernel::{Cx, wake};
use crate::syscall::{SysResult, get, put};
use crate::uaccess::UserSlice;

struct CtlElemDef {
    numid: u32,
    iface: u32,
    device: u32,
    subdevice: u32,
    name: &'static [u8],
    index: u32,
}

const CTL_ELEMS: [CtlElemDef; 3] = [
    CtlElemDef {
        numid: 1,
        iface: SNDRV_CTL_ELEM_IFACE_MIXER,
        device: 0,
        subdevice: 0,
        name: b"Master Playback Volume",
        index: 0,
    },
    CtlElemDef {
        numid: 2,
        iface: SNDRV_CTL_ELEM_IFACE_MIXER,
        device: 0,
        subdevice: 0,
        name: b"Master Playback Switch",
        index: 0,
    },
    CtlElemDef {
        numid: 3,
        iface: SNDRV_CTL_ELEM_IFACE_PCM,
        device: 0,
        subdevice: 0,
        name: b"Playback Channel Map",
        index: 0,
    },
];

fn write_elem_id(dst: &mut [u8], def: &CtlElemDef) {
    dst[..64].fill(0);
    w_u32(dst, 0, def.numid);
    w_u32(dst, 4, def.iface);
    w_u32(dst, 8, def.device);
    w_u32(dst, 12, def.subdevice);
    w_cstr(&mut dst[16..60], def.name);
    w_u32(dst, 60, def.index);
}

fn lookup_elem(id: &[u8]) -> Result<&'static CtlElemDef, Errno> {
    let numid = r_u32(id, 0);
    if numid != 0 {
        return CTL_ELEMS
            .iter()
            .find(|e| e.numid == numid)
            .ok_or(Errno::ENOENT);
    }
    let iface = r_u32(id, 4);
    let device = r_u32(id, 8);
    let subdevice = r_u32(id, 12);
    let name = cstr_bytes(&id[16..60]);
    let index = r_u32(id, 60);
    CTL_ELEMS
        .iter()
        .find(|e| {
            e.iface == iface
                && e.device == device
                && e.subdevice == subdevice
                && e.name == name
                && e.index == index
        })
        .ok_or(Errno::ENOENT)
}

pub(crate) struct AlsaControlFile {
    card: Arc<AudioCard>,
    events: Arc<ControlEvents>,
    prefer_subdevice: Cell<i32>,
}

pub(in crate::syscall) fn open_control(cx: &Cx<'_>) -> Result<Rc<AlsaControlFile>, Errno> {
    let card = cx.kr().audio.clone().ok_or(Errno::ENXIO)?;
    let events = ControlEvents::new();
    card.register_ctl_listener(&events);
    Ok(Rc::new(AlsaControlFile {
        card,
        events,
        prefer_subdevice: Cell::new(-1),
    }))
}

impl AlsaControlFile {
    pub(crate) fn readiness(&self) -> i16 {
        if self.events.has_events() {
            POLLIN | POLLRDNORM
        } else {
            0
        }
    }

    pub(crate) fn wake_object(&self) -> wake::Object {
        self.events.wake_object()
    }

    pub(crate) fn generation(&self) -> u64 {
        self.events.generation()
    }
}

pub(in crate::syscall) fn control_read(
    cx: &mut Cx<'_>,
    ctl: &Rc<AlsaControlFile>,
    nonblock: bool,
    buf: &mut [u8],
) -> Result<usize, Errno> {
    const EVENT_SIZE: usize = 72;
    if buf.len() < EVENT_SIZE {
        return Err(Errno::EINVAL);
    }
    loop {
        let mut written = 0;
        while written + EVENT_SIZE <= buf.len() {
            let Some(ev) = ctl.events.pop() else {
                break;
            };
            let dst = &mut buf[written..written + EVENT_SIZE];
            dst.fill(0);
            w_u32(dst, 0, SNDRV_CTL_EVENT_ELEM);
            w_u32(dst, 4, SNDRV_CTL_EVENT_MASK_VALUE);
            w_u32(dst, 8, ev.numid);
            w_u32(dst, 12, ev.iface);
            w_u32(dst, 16, ev.device);
            w_u32(dst, 20, ev.subdevice);
            w_cstr(&mut dst[24..68], ev.name);
            w_u32(dst, 68, ev.index);
            written += EVENT_SIZE;
        }
        if written > 0 {
            return Ok(written);
        }
        if nonblock {
            return Err(Errno::EAGAIN);
        }
        if cx.interrupted() {
            return Err(Errno::ERESTARTSYS);
        }
        cx.wait_objects(None, &mut [], wake::FILE, &[ctl.wake_object()])?;
    }
}

pub(super) fn fill_pcm_info(buf: &mut [u8], direction: Direction, subdevice: u32, avail: u32) {
    buf.fill(0);
    w_u32(buf, 0, 0); // device 0
    w_u32(buf, 4, subdevice);
    w_u32(buf, 8, direction.alsa_stream());
    w_i32(buf, 12, 0); // card 0
    w_cstr(&mut buf[16..80], b"Appine PCM");
    w_cstr(&mut buf[80..160], b"Appine PCM");
    let subname = format!("subdevice #{subdevice}");
    w_cstr(&mut buf[160..192], subname.as_bytes());
    w_i32(buf, 192, 0); // dev_class: generic
    w_i32(buf, 196, 0); // dev_subclass: generic mix
    w_u32(buf, 200, direction.max_substreams() as u32);
    w_u32(buf, 204, avail);
}

pub(in crate::syscall) fn control_ioctl(
    cx: &mut Cx<'_>,
    ctl: &AlsaControlFile,
    cmd: u32,
    arg: u64,
) -> SysResult {
    match cmd {
        SNDRV_CTL_IOCTL_PVERSION => {
            put(cx, arg, SNDRV_CTL_VERSION.to_le_bytes())?;
            Ok(0)
        }
        SNDRV_CTL_IOCTL_CARD_INFO => {
            let mut info = [0u8; 376];
            w_i32(&mut info, 0, 0);
            w_cstr(&mut info[8..24], b"Appine");
            w_cstr(&mut info[24..40], b"Appine");
            w_cstr(&mut info[40..72], b"Appine Virtual Audio");
            w_cstr(&mut info[72..152], b"Appine Virtual Audio");
            w_cstr(&mut info[168..248], b"Appine Mixer");
            put(cx, arg, info)?;
            Ok(0)
        }
        SNDRV_CTL_IOCTL_PCM_NEXT_DEVICE => {
            let cur = i32::from_le_bytes(get(cx, arg)?);
            let next: i32 = if cur < 0 { 0 } else { -1 };
            put(cx, arg, next.to_le_bytes())?;
            Ok(0)
        }
        SNDRV_CTL_IOCTL_HWDEP_NEXT_DEVICE | SNDRV_CTL_IOCTL_RAWMIDI_NEXT_DEVICE => {
            let _: [u8; 4] = get(cx, arg)?;
            put(cx, arg, (-1i32).to_le_bytes())?;
            Ok(0)
        }
        SNDRV_CTL_IOCTL_PCM_INFO => {
            let mut info: [u8; 288] = get(cx, arg)?;
            let device = r_u32(&info, 0);
            let subdevice = r_u32(&info, 4);
            let stream = r_u32(&info, 8);
            let Some(direction) = Direction::from_alsa_stream(stream) else {
                return Err(Errno::ENOENT);
            };
            if device != 0 || subdevice as usize >= direction.max_substreams() {
                return Err(Errno::ENOENT);
            }
            let avail = ctl.card.available_substreams(direction);
            fill_pcm_info(&mut info, direction, subdevice, avail);
            put(cx, arg, info)?;
            Ok(0)
        }
        SNDRV_CTL_IOCTL_PCM_PREFER_SUBDEVICE => {
            let pref = i32::from_le_bytes(get(cx, arg)?);
            if pref < -1 || pref >= MAX_PLAYBACK_SUBSTREAMS.max(MAX_CAPTURE_SUBSTREAMS) as i32 {
                return Err(Errno::EINVAL);
            }
            ctl.prefer_subdevice.set(pref);
            Ok(0)
        }
        SNDRV_CTL_IOCTL_ELEM_LIST => {
            let mut list: [u8; 80] = get(cx, arg)?;
            let offset = r_u32(&list, 0) as usize;
            let space = r_u32(&list, 4) as usize;
            let pids = r_u64(&list, 16);
            let total = CTL_ELEMS.len();
            let mut used = 0u32;
            if space > 0 && offset < total {
                if pids == 0 {
                    return Err(Errno::EFAULT);
                }
                let count = space.min(total - offset);
                let mut out = vec![0u8; count * 64];
                for (i, def) in CTL_ELEMS[offset..offset + count].iter().enumerate() {
                    write_elem_id(&mut out[i * 64..(i + 1) * 64], def);
                }
                cx.write_user(UserSlice::new(pids, out.len()), &out)?;
                used = count as u32;
            }
            w_u32(&mut list, 8, used);
            w_u32(&mut list, 12, total as u32);
            put(cx, arg, list)?;
            Ok(0)
        }
        SNDRV_CTL_IOCTL_ELEM_INFO => {
            let mut info: [u8; 272] = get(cx, arg)?;
            let def = lookup_elem(&info[..64])?;
            info.fill(0);
            write_elem_id(&mut info[..64], def);
            w_i32(&mut info, 76, -1); // owner
            match def.numid {
                1 => {
                    w_u32(&mut info, 64, SNDRV_CTL_ELEM_TYPE_INTEGER);
                    w_u32(
                        &mut info,
                        68,
                        SNDRV_CTL_ELEM_ACCESS_READWRITE | SNDRV_CTL_ELEM_ACCESS_TLV_READ,
                    );
                    w_u32(&mut info, 72, 1);
                    w_i64(&mut info, 80, 0);
                    w_i64(&mut info, 88, 100);
                    w_i64(&mut info, 96, 1);
                }
                2 => {
                    w_u32(&mut info, 64, SNDRV_CTL_ELEM_TYPE_BOOLEAN);
                    w_u32(&mut info, 68, SNDRV_CTL_ELEM_ACCESS_READWRITE);
                    w_u32(&mut info, 72, 1);
                    w_i64(&mut info, 80, 0);
                    w_i64(&mut info, 88, 1);
                    w_i64(&mut info, 96, 0);
                }
                3 => {
                    w_u32(&mut info, 64, SNDRV_CTL_ELEM_TYPE_INTEGER);
                    w_u32(
                        &mut info,
                        68,
                        SNDRV_CTL_ELEM_ACCESS_READ | SNDRV_CTL_ELEM_ACCESS_TLV_READ,
                    );
                    w_u32(&mut info, 72, 2);
                    w_i64(&mut info, 80, 0);
                    w_i64(&mut info, 88, SNDRV_CHMAP_LAST);
                    w_i64(&mut info, 96, 0);
                }
                _ => return Err(Errno::ENOENT),
            }
            put(cx, arg, info)?;
            Ok(0)
        }
        SNDRV_CTL_IOCTL_ELEM_READ => {
            let mut val = vec![0u8; 1224];
            cx.read_user(UserSlice::new(arg, val.len()), &mut val)?;
            let def = lookup_elem(&val[..64])?;
            write_elem_id(&mut val[..64], def);
            val[72..1096].fill(0);
            match def.numid {
                1 => w_i64(&mut val, 72, ctl.card.volume() as i64),
                2 => w_i64(&mut val, 72, i64::from(ctl.card.unmuted())),
                3 => {
                    w_i64(&mut val, 72, SNDRV_CHMAP_FL as i64);
                    w_i64(&mut val, 80, SNDRV_CHMAP_FR as i64);
                }
                _ => return Err(Errno::ENOENT),
            }
            cx.write_user(UserSlice::new(arg, val.len()), &val)?;
            Ok(0)
        }
        SNDRV_CTL_IOCTL_ELEM_WRITE => {
            let mut val = vec![0u8; 1224];
            cx.read_user(UserSlice::new(arg, val.len()), &mut val)?;
            let def = lookup_elem(&val[..64])?;
            let changed = match def.numid {
                1 => {
                    let v = r_i64(&val, 72);
                    if !(0..=100).contains(&v) {
                        return Err(Errno::EINVAL);
                    }
                    ctl.card.set_volume(v as u32)
                }
                2 => {
                    let v = r_i64(&val, 72);
                    if !(0..=1).contains(&v) {
                        return Err(Errno::EINVAL);
                    }
                    ctl.card.set_unmuted(v != 0)
                }
                3 => return Err(Errno::EPERM),
                _ => return Err(Errno::ENOENT),
            };
            write_elem_id(&mut val[..64], def);
            cx.write_user(UserSlice::new(arg, val.len()), &val)?;
            if changed {
                ctl.card.notify_ctl_event(CtlEvent {
                    numid: def.numid,
                    iface: def.iface,
                    device: def.device,
                    subdevice: def.subdevice,
                    name: def.name,
                    index: def.index,
                });
            }
            Ok(0)
        }
        SNDRV_CTL_IOCTL_TLV_READ => {
            let mut hdr: [u8; 8] = get(cx, arg)?;
            let numid = r_u32(&hdr, 0);
            let len = r_u32(&hdr, 4) as usize;
            if len < 8 {
                return Err(Errno::EINVAL);
            }
            let words: &[u32] = match numid {
                1 => &[SNDRV_CTL_TLVT_DB_MINMAX_MUTE, 8, (-6000i32) as u32, 0u32],
                3 => &[
                    SNDRV_CTL_TLVT_CONTAINER,
                    28,
                    SNDRV_CTL_TLVT_CHMAP_FIXED,
                    4,
                    SNDRV_CHMAP_MONO,
                    SNDRV_CTL_TLVT_CHMAP_FIXED,
                    8,
                    SNDRV_CHMAP_FL,
                    SNDRV_CHMAP_FR,
                ],
                2 => return Err(Errno::ENXIO),
                _ => return Err(Errno::ENOENT),
            };
            let byte_len = words.len() * 4;
            if len < byte_len {
                return Err(Errno::ENOMEM);
            }
            let mut payload = Vec::with_capacity(byte_len);
            for w in words {
                payload.extend_from_slice(&w.to_le_bytes());
            }
            let data_ptr = arg.checked_add(8).ok_or(Errno::EFAULT)?;
            cx.write_user(UserSlice::new(data_ptr, payload.len()), &payload)?;
            w_u32(&mut hdr, 4, byte_len as u32);
            put(cx, arg, hdr)?;
            Ok(0)
        }
        SNDRV_CTL_IOCTL_SUBSCRIBE_EVENTS => {
            let req = i32::from_le_bytes(get(cx, arg)?);
            if req == 0 {
                ctl.events.set_subscribed(false);
            } else if req > 0 {
                ctl.events.set_subscribed(true);
            }
            let cur = i32::from(ctl.events.is_subscribed());
            put(cx, arg, cur.to_le_bytes())?;
            Ok(0)
        }
        _ => {
            crate::stub::ioctl(cx, cmd, "alsa_ctl");
            Err(Errno::ENOTTY)
        }
    }
}
