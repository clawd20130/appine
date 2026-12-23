//! Built-in static US evdev XKB keymap (`XKB_KEYMAP_FORMAT_TEXT_V1`).
//!
//! Avoids any runtime dependency on `libxkbcommon` or `xkeyboard-config` on the host while
//! supplying a valid, sealed `memfd` for `wl_keyboard.keymap` that `libxkbcommon` in GTK, Qt,
//! SDL, Firefox, foot, and Xwayland parses directly.
//!
//! XKB evdev keycodes equal `linux_evdev_scancode + 8`.

use std::ffi::CStr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use appine_kernel::errno::Errno;

/// Standard US-ASCII evdev XKB keymap covering printable ASCII, `F1`–`F12`, navigation, arrows,
/// numpad, and standard modifiers (`Shift`, `Control`, `Mod1`/Alt, `Mod4`/Super, `Lock`/CapsLock,
/// `Mod2`/NumLock).
pub const EVDEV_US_KEYMAP: &str = r#"xkb_keymap {
xkb_keycodes "evdev+aliases(qwerty)" {
    minimum = 8;
    maximum = 255;

    <ESC> = 9;
    <AE01> = 10;
    <AE02> = 11;
    <AE03> = 12;
    <AE04> = 13;
    <AE05> = 14;
    <AE06> = 15;
    <AE07> = 16;
    <AE08> = 17;
    <AE09> = 18;
    <AE10> = 19;
    <AE11> = 20;
    <AE12> = 21;
    <BKSP> = 22;
    <TAB> = 23;
    <AD01> = 24;
    <AD02> = 25;
    <AD03> = 26;
    <AD04> = 27;
    <AD05> = 28;
    <AD06> = 29;
    <AD07> = 30;
    <AD08> = 31;
    <AD09> = 32;
    <AD10> = 33;
    <AD11> = 34;
    <AD12> = 35;
    <RTRN> = 36;
    <LCTL> = 37;
    <AC01> = 38;
    <AC02> = 39;
    <AC03> = 40;
    <AC04> = 41;
    <AC05> = 42;
    <AC06> = 43;
    <AC07> = 44;
    <AC08> = 45;
    <AC09> = 46;
    <AC10> = 47;
    <AC11> = 48;
    <TLDE> = 49;
    <LFSH> = 50;
    <BKSL> = 51;
    <AB01> = 52;
    <AB02> = 53;
    <AB03> = 54;
    <AB04> = 55;
    <AB05> = 56;
    <AB06> = 57;
    <AB07> = 58;
    <AB08> = 59;
    <AB09> = 60;
    <AB10> = 61;
    <RTSH> = 62;
    <KPMU> = 63;
    <LALT> = 64;
    <SPCE> = 65;
    <CAPS> = 66;
    <FK01> = 67;
    <FK02> = 68;
    <FK03> = 69;
    <FK04> = 70;
    <FK05> = 71;
    <FK06> = 72;
    <FK07> = 73;
    <FK08> = 74;
    <FK09> = 75;
    <FK10> = 76;
    <NMLK> = 77;
    <SCLK> = 78;
    <KP7> = 79;
    <KP8> = 80;
    <KP9> = 81;
    <KPSU> = 82;
    <KP4> = 83;
    <KP5> = 84;
    <KP6> = 85;
    <KPAD> = 86;
    <KP1> = 87;
    <KP2> = 88;
    <KP3> = 89;
    <KP0> = 90;
    <KPDL> = 91;
    <FK11> = 95;
    <FK12> = 96;
    <KPEN> = 104;
    <RCTL> = 105;
    <KPDV> = 106;
    <PRSC> = 107;
    <RALT> = 108;
    <HOME> = 110;
    <UP> = 111;
    <PGUP> = 112;
    <LEFT> = 113;
    <RGHT> = 114;
    <END> = 115;
    <DOWN> = 116;
    <PGDN> = 117;
    <INS> = 118;
    <DELE> = 119;
    <PAUS> = 127;
    <LWIN> = 133;
    <RWIN> = 134;
    <COMP> = 135;

    indicator 1 = "Caps Lock";
    indicator 2 = "Num Lock";
    indicator 3 = "Scroll Lock";
};

xkb_types "complete" {
    virtual_modifiers NumLock,Alt,LevelThree,LAlt,RAlt,RControl,LControl,ScrollLock,LevelFive,AltGr,Meta,Super,Hyper;

    type "ONE_LEVEL" {
        modifiers= none;
        level_name[Level1]= "Any";
    };
    type "TWO_LEVEL" {
        modifiers= Shift;
        map[Shift]= Level2;
        level_name[Level1]= "Base";
        level_name[Level2]= "Shift";
    };
    type "ALPHABETIC" {
        modifiers= Shift+Lock;
        map[Shift]= Level2;
        map[Lock]= Level2;
        level_name[Level1]= "Base";
        level_name[Level2]= "Caps";
    };
    type "KEYPAD" {
        modifiers= Shift+NumLock;
        map[Shift]= Level2;
        map[NumLock]= Level2;
        level_name[Level1]= "Base";
        level_name[Level2]= "Number";
    };
    type "PC_CONTROL_LEVEL2" {
        modifiers= Control;
        map[Control]= Level2;
        level_name[Level1]= "Base";
        level_name[Level2]= "Control";
    };
    type "PC_ALT_LEVEL2" {
        modifiers= Alt;
        map[Alt]= Level2;
        level_name[Level1]= "Base";
        level_name[Level2]= "Alt";
    };
};

xkb_compatibility "complete" {
    virtual_modifiers NumLock,Alt,LevelThree,LAlt,RAlt,RControl,LControl,ScrollLock,LevelFive,AltGr,Meta,Super,Hyper;

    interpret.useModMapMods= AnyLevel;
    interpret.repeat= False;

    interpret Shift_L+AnyOf(all) {
        action= SetMods(modifiers=Shift,clearLocks);
    };
    interpret Shift_R+AnyOf(all) {
        action= SetMods(modifiers=Shift,clearLocks);
    };
    interpret Control_L+AnyOf(all) {
        action= SetMods(modifiers=Control,clearLocks);
    };
    interpret Control_R+AnyOf(all) {
        action= SetMods(modifiers=Control,clearLocks);
    };
    interpret Alt_L+AnyOf(all) {
        virtualModifier= Alt;
        action= SetMods(modifiers=modMapMods,clearLocks);
    };
    interpret Alt_R+AnyOf(all) {
        virtualModifier= Alt;
        action= SetMods(modifiers=modMapMods,clearLocks);
    };
    interpret Super_L+AnyOf(all) {
        virtualModifier= Super;
        action= SetMods(modifiers=modMapMods,clearLocks);
    };
    interpret Super_R+AnyOf(all) {
        virtualModifier= Super;
        action= SetMods(modifiers=modMapMods,clearLocks);
    };
    interpret Caps_Lock+AnyOfOrNone(all) {
        action= LockMods(modifiers=Lock);
    };
    interpret Num_Lock+AnyOfOrNone(all) {
        virtualModifier= NumLock;
        action= LockMods(modifiers=NumLock);
    };
    interpret Any+AnyOf(all) {
        action= SetMods(modifiers=modMapMods,clearLocks);
    };

    indicator "Caps Lock" {
        whichModState= locked;
        modifiers= Lock;
    };
    indicator "Num Lock" {
        whichModState= locked;
        modifiers= NumLock;
    };
};

xkb_symbols "pc+us+inet(evdev)" {
    name[group1]="English (US)";

    key <ESC>  { [ Escape ] };
    key <AE01> { [ 1, exclam ] };
    key <AE02> { [ 2, at ] };
    key <AE03> { [ 3, numbersign ] };
    key <AE04> { [ 4, dollar ] };
    key <AE05> { [ 5, percent ] };
    key <AE06> { [ 6, asciicircum ] };
    key <AE07> { [ 7, ampersand ] };
    key <AE08> { [ 8, asterisk ] };
    key <AE09> { [ 9, parenleft ] };
    key <AE10> { [ 0, parenright ] };
    key <AE11> { [ minus, underscore ] };
    key <AE12> { [ equal, plus ] };
    key <BKSP> { [ BackSpace, BackSpace ] };
    key <TAB>  { [ Tab, ISO_Left_Tab ] };

    key <AD01> { [ q, Q ] };
    key <AD02> { [ w, W ] };
    key <AD03> { [ e, E ] };
    key <AD04> { [ r, R ] };
    key <AD05> { [ t, T ] };
    key <AD06> { [ y, Y ] };
    key <AD07> { [ u, U ] };
    key <AD08> { [ i, I ] };
    key <AD09> { [ o, O ] };
    key <AD10> { [ p, P ] };
    key <AD11> { [ bracketleft, braceleft ] };
    key <AD12> { [ bracketright, braceright ] };
    key <RTRN> { [ Return ] };

    key <LCTL> { [ Control_L ] };
    key <AC01> { [ a, A ] };
    key <AC02> { [ s, S ] };
    key <AC03> { [ d, D ] };
    key <AC04> { [ f, F ] };
    key <AC05> { [ g, G ] };
    key <AC06> { [ h, H ] };
    key <AC07> { [ j, J ] };
    key <AC08> { [ k, K ] };
    key <AC09> { [ l, L ] };
    key <AC10> { [ semicolon, colon ] };
    key <AC11> { [ apostrophe, quotedbl ] };
    key <TLDE> { [ grave, asciitilde ] };

    key <LFSH> { [ Shift_L ] };
    key <BKSL> { [ backslash, bar ] };
    key <AB01> { [ z, Z ] };
    key <AB02> { [ x, X ] };
    key <AB03> { [ c, C ] };
    key <AB04> { [ v, V ] };
    key <AB05> { [ b, B ] };
    key <AB06> { [ n, N ] };
    key <AB07> { [ m, M ] };
    key <AB08> { [ comma, less ] };
    key <AB09> { [ period, greater ] };
    key <AB10> { [ slash, question ] };
    key <RTSH> { [ Shift_R ] };

    key <KPMU> { [ KP_Multiply, KP_Multiply ] };
    key <LALT> { [ Alt_L, Meta_L ] };
    key <SPCE> { [ space ] };
    key <CAPS> { [ Caps_Lock ] };

    key <FK01> { [ F1 ] };
    key <FK02> { [ F2 ] };
    key <FK03> { [ F3 ] };
    key <FK04> { [ F4 ] };
    key <FK05> { [ F5 ] };
    key <FK06> { [ F6 ] };
    key <FK07> { [ F7 ] };
    key <FK08> { [ F8 ] };
    key <FK09> { [ F9 ] };
    key <FK10> { [ F10 ] };
    key <NMLK> { [ Num_Lock ] };
    key <SCLK> { [ Scroll_Lock ] };

    key <KP7>  { [ KP_Home, KP_7 ] };
    key <KP8>  { [ KP_Up, KP_8 ] };
    key <KP9>  { [ KP_Prior, KP_9 ] };
    key <KPSU> { [ KP_Subtract, KP_Subtract ] };
    key <KP4>  { [ KP_Left, KP_4 ] };
    key <KP5>  { [ KP_Begin, KP_5 ] };
    key <KP6>  { [ KP_Right, KP_6 ] };
    key <KPAD> { [ KP_Add, KP_Add ] };
    key <KP1>  { [ KP_End, KP_1 ] };
    key <KP2>  { [ KP_Down, KP_2 ] };
    key <KP3>  { [ KP_Next, KP_3 ] };
    key <KP0>  { [ KP_Insert, KP_0 ] };
    key <KPDL> { [ KP_Delete, KP_Decimal ] };

    key <FK11> { [ F11 ] };
    key <FK12> { [ F12 ] };
    key <KPEN> { [ KP_Enter ] };
    key <RCTL> { [ Control_R ] };
    key <KPDV> { [ KP_Divide, KP_Divide ] };
    key <PRSC> { [ Print, Sys_Req ] };
    key <RALT> { [ Alt_R, Meta_R ] };
    key <HOME> { [ Home ] };
    key <UP>   { [ Up ] };
    key <PGUP> { [ Prior ] };
    key <LEFT> { [ Left ] };
    key <RGHT> { [ Right ] };
    key <END>  { [ End ] };
    key <DOWN> { [ Down ] };
    key <PGDN> { [ Next ] };
    key <INS>  { [ Insert ] };
    key <DELE> { [ Delete ] };
    key <PAUS> { [ Pause, Break ] };
    key <LWIN> { [ Super_L ] };
    key <RWIN> { [ Super_R ] };
    key <COMP> { [ Menu ] };

    modifier_map Shift   { <LFSH>, <RTSH> };
    modifier_map Lock    { <CAPS> };
    modifier_map Control { <LCTL>, <RCTL> };
    modifier_map Mod1    { <LALT>, <RALT> };
    modifier_map Mod2    { <NMLK> };
    modifier_map Mod4    { <LWIN>, <RWIN> };
};
};
"#;

/// Creates a fresh read-only sealed `memfd` containing `EVDEV_US_KEYMAP` plus a trailing NUL byte,
/// rewound to offset 0, returning `(fd, size_including_nul)`.
pub fn create_keymap_memfd() -> Result<(OwnedFd, u32), Errno> {
    let mut payload = Vec::with_capacity(EVDEV_US_KEYMAP.len() + 1);
    payload.extend_from_slice(EVDEV_US_KEYMAP.as_bytes());
    payload.push(0);
    let owned = sealed_memfd(c"appine-xkb-keymap", &payload)?;
    Ok((owned, payload.len() as u32))
}

/// Creates a `memfd` named `name` holding `payload`, rewound to offset 0 and sealed against
/// writes and resizing where the host allows sealing.
pub(crate) fn sealed_memfd(name: &CStr, payload: &[u8]) -> Result<OwnedFd, Errno> {
    const MFD_NOEXEC_SEAL: u32 = 0x0008;

    let (raw_fd, can_seal) = unsafe {
        let fd = libc::memfd_create(
            name.as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING | MFD_NOEXEC_SEAL,
        );
        if fd >= 0 {
            (fd, true)
        } else {
            let e = std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EINVAL);
            if e == libc::EINVAL {
                let fd2 =
                    libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING);
                if fd2 >= 0 {
                    (fd2, true)
                } else {
                    let fd3 = libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC);
                    if fd3 >= 0 {
                        (fd3, false)
                    } else {
                        return Err(Errno(
                            std::io::Error::last_os_error()
                                .raw_os_error()
                                .unwrap_or(libc::ENOMEM),
                        ));
                    }
                }
            } else {
                return Err(Errno(e));
            }
        }
    };

    // SAFETY: `raw_fd` was just created by `memfd_create` and has no other owner.
    let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut written = 0;
    while written < payload.len() {
        let n = appine_hal::write(owned.as_raw_fd(), &payload[written..]).map_err(Errno)?;
        written += n;
    }
    appine_hal::lseek(owned.as_raw_fd(), 0, libc::SEEK_SET).map_err(Errno)?;

    if can_seal {
        let seals =
            libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE | libc::F_SEAL_SEAL;
        let _ = unsafe { libc::fcntl(owned.as_raw_fd(), libc::F_ADD_SEALS, seals) };
    }

    Ok(owned)
}

// ---- XKB modifier bits matching EVDEV_US_KEYMAP ----

pub const MOD_SHIFT: u32 = 1 << 0;
pub const MOD_LOCK: u32 = 1 << 1;
pub const MOD_CTRL: u32 = 1 << 2;
pub const MOD_ALT: u32 = 1 << 3;
pub const MOD_NUM_LOCK: u32 = 1 << 4;
pub const MOD_SUPER: u32 = 1 << 6;

// ---- Common Linux evdev scancodes (XKB keycode - 8) ----

pub const KEY_ESC: u32 = 1;
pub const KEY_BACKSPACE: u32 = 14;
pub const KEY_TAB: u32 = 15;
pub const KEY_ENTER: u32 = 28;
pub const KEY_SPACE: u32 = 57;
pub const KEY_DELETE: u32 = 111;

/// Maps an ASCII character to `(linux_evdev_scancode, needs_shift)` under [`EVDEV_US_KEYMAP`].
///
/// Used when synthesizing `wl_keyboard` fallback events for clients without active
/// `zwp_text_input_v3` (e.g., `Xwayland`, legacy SDL2) or when combining soft-keyboard input with
/// latched `Ctrl`/`Alt`/`Super` modifiers.
pub fn ascii_char_to_evdev(ch: char) -> Option<(u32, bool)> {
    Some(match ch {
        '\x1b' => (KEY_ESC, false),
        '\x08' => (KEY_BACKSPACE, false),
        '\t' => (KEY_TAB, false),
        '\n' | '\r' => (KEY_ENTER, false),
        ' ' => (KEY_SPACE, false),

        '1' => (2, false),
        '!' => (2, true),
        '2' => (3, false),
        '@' => (3, true),
        '3' => (4, false),
        '#' => (4, true),
        '4' => (5, false),
        '$' => (5, true),
        '5' => (6, false),
        '%' => (6, true),
        '6' => (7, false),
        '^' => (7, true),
        '7' => (8, false),
        '&' => (8, true),
        '8' => (9, false),
        '*' => (9, true),
        '9' => (10, false),
        '(' => (10, true),
        '0' => (11, false),
        ')' => (11, true),
        '-' => (12, false),
        '_' => (12, true),
        '=' => (13, false),
        '+' => (13, true),

        'q' => (16, false),
        'Q' => (16, true),
        'w' => (17, false),
        'W' => (17, true),
        'e' => (18, false),
        'E' => (18, true),
        'r' => (19, false),
        'R' => (19, true),
        't' => (20, false),
        'T' => (20, true),
        'y' => (21, false),
        'Y' => (21, true),
        'u' => (22, false),
        'U' => (22, true),
        'i' => (23, false),
        'I' => (23, true),
        'o' => (24, false),
        'O' => (24, true),
        'p' => (25, false),
        'P' => (25, true),
        '[' => (26, false),
        '{' => (26, true),
        ']' => (27, false),
        '}' => (27, true),

        'a' => (30, false),
        'A' => (30, true),
        's' => (31, false),
        'S' => (31, true),
        'd' => (32, false),
        'D' => (32, true),
        'f' => (33, false),
        'F' => (33, true),
        'g' => (34, false),
        'G' => (34, true),
        'h' => (35, false),
        'H' => (35, true),
        'j' => (36, false),
        'J' => (36, true),
        'k' => (37, false),
        'K' => (37, true),
        'l' => (38, false),
        'L' => (38, true),
        ';' => (39, false),
        ':' => (39, true),
        '\'' => (40, false),
        '"' => (40, true),
        '`' => (41, false),
        '~' => (41, true),
        '\\' => (43, false),
        '|' => (43, true),

        'z' => (44, false),
        'Z' => (44, true),
        'x' => (45, false),
        'X' => (45, true),
        'c' => (46, false),
        'C' => (46, true),
        'v' => (47, false),
        'V' => (47, true),
        'b' => (48, false),
        'B' => (48, true),
        'n' => (49, false),
        'N' => (49, true),
        'm' => (50, false),
        'M' => (50, true),
        ',' => (51, false),
        '<' => (51, true),
        '.' => (52, false),
        '>' => (52, true),
        '/' => (53, false),
        '?' => (53, true),

        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_printable_ascii_maps_to_evdev() {
        for b in 0x20u8..=0x7eu8 {
            let ch = b as char;
            let mapped = ascii_char_to_evdev(ch);
            assert!(mapped.is_some(), "missing evdev mapping for {ch:?}");
            let (code, _) = mapped.unwrap();
            assert!(
                code > 0 && code < 128,
                "invalid evdev code {code} for {ch:?}"
            );
        }
        assert_eq!(ascii_char_to_evdev('\n'), Some((KEY_ENTER, false)));
        assert_eq!(ascii_char_to_evdev('\t'), Some((KEY_TAB, false)));
        assert_eq!(ascii_char_to_evdev('\x08'), Some((KEY_BACKSPACE, false)));
        assert_eq!(ascii_char_to_evdev('中'), None);
    }
}
