// SPDX-License-Identifier: Apache-2.0
//! HID 1.11, B.1 и F.3. Два байта состояния и шесть Usage.
//! Наружу — переходы физических клавиш в тех же кодах EV_KEY, что у virtio-input.

const MODIFIERS: [u8; 8] = [29, 42, 56, 0, 97, 54, 100, 0];

/// HID Usage Tables 1.5, страница Keyboard/Keypad, коды Linux input.
fn physical(usage: u8) -> Option<u8> {
    const LETTERS: [u8; 26] = [
        30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, 49, 24, 25, 16, 19, 31, 20, 22, 47, 17,
        45, 21, 44,
    ];
    Some(match usage {
        0x04..=0x1d => LETTERS[usize::from(usage - 4)],
        0x1e..=0x27 => 2 + usage - 0x1e,
        0x28 => 28, // Enter
        0x29 => 1,
        0x2a => 14,
        0x2b => 15,
        0x2c => 57,
        0x2d => 12,
        0x2e => 13,
        0x2f => 26,
        0x30 => 27,
        0x31 | 0x32 => 43,
        0x33 => 39,
        0x34 => 40,
        0x35 => 41,
        0x36 => 51,
        0x37 => 52,
        0x38 => 53,
        0x39 => 58, // Caps Lock
        0x3a..=0x43 => 59 + usage - 0x3a,
        0x44 => 87,
        0x45 => 88,
        0x49 => 110, // Insert
        0x4a => 102,
        0x4b => 104,
        0x4c => 111,
        0x4d => 107,
        0x4e => 109,
        0x4f => 106,
        0x50 => 105,
        0x51 => 108,
        0x52 => 103,
        0x58 => 96, // Enter цифровой клавиатуры
        _ => return None,
    })
}

#[derive(Default)]
pub struct Keys {
    down: u128,
}

impl Keys {
    /// Неполный отчёт, дубль или ErrorRollOver не меняет последний
    /// известный набор. Изменение позиций в массиве не означает нажатия.
    pub fn report(&mut self, data: &[u8], mut emit: impl FnMut(u16, bool)) -> bool {
        let [mods, 0, usages @ ..] = data else {
            return false;
        };
        if usages.len() != 6 {
            return false;
        }
        let mut next = 0u128;
        for (i, code) in MODIFIERS.into_iter().enumerate() {
            if code != 0 && *mods & (1 << i) != 0 {
                next |= 1u128 << code;
            }
        }
        let mut keys = [0; 6];
        for (key, &usage) in keys.iter_mut().zip(usages) {
            if (1..=3).contains(&usage) || usage >= 0xe0 {
                return false;
            }
            if let Some(code) = physical(usage) {
                let b = 1u128 << code;
                if next & b != 0 {
                    return false;
                }
                next |= b;
                *key = code;
            }
        }
        let mut released = self.down & !next;
        while released != 0 {
            emit(released.trailing_zeros() as u16, false);
            released &= released - 1;
        }
        let pressed = next & !self.down;
        for code in MODIFIERS.into_iter().chain(keys) {
            if code != 0 && pressed & (1u128 << code) != 0 {
                emit(u16::from(code), true);
            }
        }
        self.down = next;
        true
    }
}
