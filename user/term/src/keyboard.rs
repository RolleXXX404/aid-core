// SPDX-License-Identifier: Apache-2.0
//! Клавиатура Э5. События virtio-input используют коды Linux EV_KEY.
//! По таблице раскладки получаются знаки, модификаторы остаются в Key.
//! Ctrl с буквой привязан к физической клавише при обеих раскладках.

use aid_abi::term::{key, session::Key};

const EV_SYN: u16 = 0;
const EV_KEY: u16 = 1;
const SYN_DROPPED: u16 = 3;
pub const CONFIG_BYTES: usize = 8 + 128;
pub const SELECT: u8 = 0x11; // VIRTIO_INPUT_CFG_EV_BITS
pub const SUBSEL: u8 = EV_KEY as u8;
pub const EV_LED: u8 = 0x11;
const NUM: u8 = 1;
const CAPS: u8 = 2;
const SCROLL: u8 = 4;

/// Только объявленные индикаторы. Отсутствие statusq-функций не мешает вводу.
pub fn led_mask(config: &[u8]) -> u8 {
    let [SELECT, EV_LED, len, _, _, _, _, _, data @ ..] = config else {
        return 0;
    };
    if !(1..=128).contains(len) || usize::from(*len) > data.len() {
        return 0;
    }
    data[0] & (NUM | CAPS | SCROLL)
}

/// Тип устройства 18 общий для мыши, планшета и клавиатуры.
/// Проверяем селекторы и размер до обращения к битовой карте.
pub fn is_keyboard(config: &[u8]) -> bool {
    let [SELECT, SUBSEL, size, _, _, _, _, _, tail @ ..] = config else {
        return false;
    };
    let n = usize::from(*size);
    if n > 128 || n > tail.len() {
        return false;
    }
    [16usize, 28, 30, 42, 44, 57]
        .into_iter()
        .all(|code| code / 8 < n && tail[code / 8] & (1 << (code % 8)) != 0)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Press {
    Key(Key),
    Break,
}

#[derive(Default)]
pub struct Keyboard {
    held: u128,
    locks: u8,
    russian: bool,
}

impl Keyboard {
    pub fn indicators(&self) -> u8 {
        self.locks
    }

    fn modifiers(&self) -> u8 {
        let any = |a: u16, b: u16| self.held & ((1u128 << a) | (1u128 << b)) != 0;
        (u8::from(any(42, 54)) * key::SHIFT)
            | (u8::from(any(29, 97)) * key::CTRL)
            | (u8::from(any(56, 100)) * key::ALT)
    }

    /// Разбор одного virtio_input_event. Отпускание меняет состояние,
    /// автоповтор разрешён для уже нажатой клавиши, кроме переключателей.
    pub fn event(&mut self, data: &[u8]) -> Option<Press> {
        let &[a, b, c, d, e, f, g, h] = data else {
            return None;
        };
        let ty = u16::from_le_bytes([a, b]);
        let code = u16::from_le_bytes([c, d]);
        let action = u32::from_le_bytes([e, f, g, h]);
        if ty == EV_SYN && code == SYN_DROPPED {
            self.held = 0;
        }
        if ty != EV_KEY {
            return None;
        }
        self.press(code, action)
    }

    /// Общее состояние модификаторов и раскладки для virtio-input и USB HID.
    /// Код физической клавиши по EV_KEY, 0 — отпускание, 1 — нажатие, 2 — повтор.
    pub fn press(&mut self, code: u16, action: u32) -> Option<Press> {
        if code >= 128 {
            return None;
        }
        let bit = 1u128 << code;
        let down = self.held & bit != 0;
        match action {
            0 => {
                self.held &= !bit;
                return None;
            }
            1 if !down => self.held |= bit,
            2 if down => {}
            _ => return None,
        }
        let mods = self.modifiers();
        let led = match code {
            58 => CAPS,
            69 => NUM,
            70 => SCROLL,
            _ => 0,
        };
        if led != 0 {
            if action == 1 {
                self.locks ^= led;
            }
            return None;
        }
        if code == 1 && mods == key::CTRL | key::ALT {
            if action == 1 {
                *self = Self::default();
                return Some(Press::Break);
            }
            return None;
        }
        if code == 57 && mods == key::CTRL {
            if action != 1 {
                return None;
            }
            self.russian = !self.russian;
        }
        let digits = (self.locks & NUM != 0) ^ (mods & key::SHIFT != 0);
        let special = match code {
            1 => key::ESC,
            14 => key::BACKSPACE,
            15 => key::TAB,
            28 | 96 => key::ENTER,
            59..=68 => key::F1 + code - 59,
            87 | 88 => key::F12 - (88 - code),
            71 if !digits => key::HOME,
            72 if !digits => key::UP,
            73 if !digits => key::PAGE_UP,
            75 if !digits => key::LEFT,
            76 if !digits => return None,
            77 if !digits => key::RIGHT,
            79 if !digits => key::END,
            80 if !digits => key::DOWN,
            81 if !digits => key::PAGE_DOWN,
            82 if !digits => key::INSERT,
            83 if !digits => key::DELETE,
            102 => key::HOME,
            103 => key::UP,
            104 => key::PAGE_UP,
            105 => key::LEFT,
            106 => key::RIGHT,
            107 => key::END,
            108 => key::DOWN,
            109 => key::PAGE_DOWN,
            110 => key::INSERT,
            111 => key::DELETE,
            _ => key::CHAR,
        };
        let ch = if special == key::CHAR {
            let ctrl = mods & key::CTRL != 0;
            let (lo, hi) = pair(code, self.russian && !ctrl)?;
            let shift = !ctrl
                && ((mods & key::SHIFT != 0) ^ (self.locks & CAPS != 0 && lo.is_alphabetic()));
            if shift { hi } else { lo }
        } else {
            return Some(Press::Key(Key {
                code: special,
                mods,
                ch: 0,
            }));
        };
        Some(Press::Key(Key {
            code: key::CHAR,
            mods,
            ch: ch as u32,
        }))
    }
}

/// Ряды физической клавиатуры. Отдельная пара у «ё», Caps Lock
/// меняет только буквы, Shift с цифрами зависит от раскладки.
fn pair(code: u16, ru: bool) -> Option<(char, char)> {
    let (start, lower, upper) = match (code, ru) {
        (2..=13, false) => (2, "1234567890-=", "!@#$%^&*()_+"),
        (2..=13, true) => (2, "1234567890-=", "!\"№;%:?*()_+"),
        (16..=27, false) => (16, "qwertyuiop[]", "QWERTYUIOP{}"),
        (16..=27, true) => (16, "йцукенгшщзхъ", "ЙЦУКЕНГШЩЗХЪ"),
        (30..=41, false) => (30, "asdfghjkl;'`", "ASDFGHJKL:\"~"),
        (30..=41, true) => (30, "фывапролджэё", "ФЫВАПРОЛДЖЭЁ"),
        (43, false) => return Some(('\\', '|')),
        (43, true) => return Some(('\\', '/')),
        (44..=53, false) => (44, "zxcvbnm,./", "ZXCVBNM<>?"),
        (44..=53, true) => (44, "ячсмитьбю.", "ЯЧСМИТЬБЮ,"),
        (55, _) => return Some(('*', '*')),
        (57, _) => return Some((' ', ' ')),
        (71..=83, _) => (71, "789-456+1230.", "789-456+1230."),
        (98, _) => return Some(('/', '/')),
        _ => return None,
    };
    let n = usize::from(code - start);
    Some((lower.chars().nth(n)?, upper.chars().nth(n)?))
}

#[cfg(test)]
mod tests;
