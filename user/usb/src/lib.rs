// SPDX-License-Identifier: Apache-2.0
//! USB 2.0, §9.6 и HID 1.11, приложение B. Только клавиатура Boot
//! на корневом порту. Дескриптор отчёта для этого протокола не нужен.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;

pub mod hid;
pub mod xhci;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Speed {
    Full = 1,
    Low = 2,
    High = 3,
}

impl Speed {
    pub fn from_port(status: u32) -> Option<Speed> {
        match (status >> 10) & 15 {
            1 => Some(Self::Full),
            2 => Some(Self::Low),
            3 => Some(Self::High),
            _ => None,
        }
    }

    pub fn ep0(self) -> u16 {
        if self == Self::High { 64 } else { 8 }
    }

    pub fn packet_size(self, first: &[u8]) -> Option<u16> {
        let &[18, 1, _, _, _, _, _, n] = first else {
            return None;
        };
        match (self, n) {
            (Self::Full, 8 | 16 | 32 | 64) | (Self::Low, 8) | (Self::High, 64) => {
                Some(u16::from(n))
            }
            _ => None,
        }
    }
}

pub const CONFIG_MAX: usize = 512;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Keyboard {
    pub configuration: u8,
    pub interface: u8,
    /// Индекс контекста конечной точки IN (номер × 2 + 1).
    pub dci: u8,
    pub max_packet: u16,
    /// Период xHCI — логарифм по основанию 2 числа микрокадров.
    pub interval: u8,
}

/// Отдельный запрос первых девяти байтов перед чтением всей конфигурации.
pub fn config_size(b: &[u8]) -> Option<usize> {
    let [9, 2, lo, hi, n, value, _, _, _, ..] = b else {
        return None;
    };
    let len = usize::from(u16::from_le_bytes([*lo, *hi]));
    ((9..=CONFIG_MAX).contains(&len) && *value != 0 && *n != 0).then_some(len)
}

/// USB 2.0, §9.6. Интерфейс, HID и Interrupt IN должны принадлежать
/// одной альтернативе. Обойти весь ответ даже после первого совпадения.
pub fn boot_keyboard(data: &[u8], speed: Speed) -> Option<Keyboard> {
    if config_size(data)? != data.len() {
        return None;
    }
    let mut b = &data[9..];
    let mut interface = None;
    let mut hid = false;
    let mut result = None;
    while !b.is_empty() {
        let n = usize::from(b[0]);
        if n < 2 {
            return None;
        }
        let d = b.get(..n)?;
        b = &b[n..];
        match d[1] {
            2 => return None,
            4 => {
                let &[9, 4, number, alt, endpoints, class, subclass, protocol, _] = d else {
                    return None;
                };
                interface = (alt == 0 && endpoints > 0 && (class, subclass, protocol) == (3, 1, 1))
                    .then_some(number);
                hid = false;
            }
            0x21 if interface.is_some() => {
                if n < 9
                    || n != 6 + 3 * usize::from(d[5])
                    || d[6] != 0x22
                    || u16::from_le_bytes([d[7], d[8]]) == 0
                {
                    return None;
                }
                hid = true;
            }
            5 => {
                let &[_, _, addr, attr, lo, hi, period, ..] = d else {
                    return None;
                };
                let Some(interface) = interface else { continue };
                if !hid || addr & 0x80 == 0 || attr & 3 != 3 {
                    continue;
                }
                let max_packet = u16::from_le_bytes([lo, hi]);
                let max = match speed {
                    Speed::Low => 8,
                    Speed::Full => 64,
                    Speed::High => 1024,
                };
                if !(0x81..=0x8f).contains(&addr) || !(8..=max).contains(&max_packet) || period == 0
                {
                    return None;
                }
                let interval = match speed {
                    Speed::High if period > 16 => return None,
                    Speed::High => period - 1,
                    Speed::Low | Speed::Full => period.ilog2() as u8 + 3,
                };
                result.get_or_insert(Keyboard {
                    configuration: data[5],
                    interface,
                    dci: (addr & 15) * 2 + 1,
                    max_packet,
                    interval,
                });
            }
            _ => {}
        }
    }
    result
}

#[cfg(test)]
mod tests;
