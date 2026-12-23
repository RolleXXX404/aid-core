// SPDX-License-Identifier: Apache-2.0
//! Частный протокол devmgr и супервизора (ADR 080).
//! Одновременно ожидается один ответ. Номер запроса не переиспользуется
//! на том же канале. При ошибке разбор не принимает ни одного дескриптора.
#![forbid(unsafe_code)]

use crate::{Error, obj};

pub const SLOTS: u8 = 64;
const VERSION: u8 = 1;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Class {
    Uart = 1,
    Console,
    Input,
    Screen,
    PciHost,
    UsbKeyboard,
    Block,
    Net,
    Entropy,
    Display,
}

impl Class {
    pub const ALL: [Self; 10] = [
        Self::Uart,
        Self::Console,
        Self::Input,
        Self::Screen,
        Self::PciHost,
        Self::UsbKeyboard,
        Self::Block,
        Self::Net,
        Self::Entropy,
        Self::Display,
    ];

    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.iter().copied().find(|&v| v as u8 == code)
    }

    pub const fn virtio(self) -> Option<u64> {
        Some(match self {
            Self::Console => 3,
            Self::Input => 18,
            Self::Block => 2,
            Self::Net => 1,
            Self::Entropy => 4,
            Self::Display => 16,
            _ => return None,
        })
    }

    pub const fn gifts(self) -> &'static [u16] {
        match self {
            Self::Screen => &[obj::FRAMEBUFFER],
            Self::PciHost => &[obj::MMIO],
            Self::UsbKeyboard => &[obj::MMIO, obj::INTERRUPT, obj::DMA_DOMAIN],
            _ => &[obj::MMIO, obj::INTERRUPT],
        }
    }

    /// Имя выбирается по таблице системного пакета. Внешней строки
    /// с именем исполняемой программы в протоколе нет.
    pub const fn program(self) -> &'static str {
        match self {
            Self::Uart => "uart",
            Self::Console => "vcon",
            Self::Input => "kbd",
            Self::Screen => "fbterm",
            Self::PciHost => "pcid",
            Self::UsbKeyboard => "usbkbd",
            Self::Block => "vblk",
            Self::Net => "vnet",
            Self::Entropy => "vrng",
            Self::Display => "vgpu",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request {
    pub class: Class,
    pub first: u8,
    pub end: u8,
    pub serial: u32,
}

impl Request {
    pub fn encode(self) -> [u8; 8] {
        let mut b = [VERSION, self.class as u8, self.first, self.end, 0, 0, 0, 0];
        b[4..].copy_from_slice(&self.serial.to_le_bytes());
        b
    }

    pub fn parse(b: &[u8], caps: usize) -> Option<Self> {
        let [VERSION, class, first, end, a, b, c, d] = *b else {
            return None;
        };
        let class = Class::from_code(class)?;
        let serial = u32::from_le_bytes([a, b, c, d]);
        if caps != 0
            || first >= end
            || end > SLOTS
            || serial == 0
            || (class == Class::Screen && (first, end) != (0, 1))
        {
            return None;
        }
        Some(Self {
            class,
            first,
            end,
            serial,
        })
    }

    pub fn reply(self, result: Result<u8, Error>) -> [u8; 16] {
        let mut buf = [0; 16];
        buf[..8].copy_from_slice(&self.encode());
        match result {
            Ok(slot) => buf[8] = slot,
            Err(e) => buf[12..].copy_from_slice(&(e.status() as i32).to_le_bytes()),
        }
        buf
    }

    /// Ошибка протокола отличается от явного отказа менеджера.
    pub fn response(self, b: &[u8], caps: usize) -> Option<Result<u8, Error>> {
        if b.len() != 16 || Self::parse(&b[..8], 0)? != self || b[9..12] != [0; 3] {
            return None;
        }
        let status = i32::from_le_bytes(b[12..].try_into().ok()?) as i64;
        if status != 0 {
            let error = Error::from_status(status)?;
            return (caps == 0 && b[8] == 0).then_some(Err(error));
        }
        ((self.first..self.end).contains(&b[8]) && caps == self.class.gifts().len())
            .then_some(Ok(b[8]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec::Vec;

    fn sample(class: Class) -> Request {
        Request {
            class,
            first: 0,
            end: if class == Class::Screen { 1 } else { SLOTS },
            serial: 42,
        }
    }

    #[test]
    fn replies_match_generation_interval_and_rights() {
        for class in Class::ALL {
            let r = sample(class);
            assert_eq!(Request::parse(&r.encode(), 0), Some(r));
            assert_eq!(Request::parse(&r.encode(), 1), None);
            let gifts = class.gifts().len();
            let reply = r.reply(Ok(r.end - 1));
            assert_eq!(r.response(&reply, gifts), Some(Ok(r.end - 1)));
            assert_eq!(r.response(&reply, gifts - 1), None);
            assert_eq!(r.response(&r.reply(Ok(r.end)), gifts), None);
            assert_eq!(
                r.response(&r.reply(Err(Error::Busy)), 0),
                Some(Err(Error::Busy))
            );
            assert_eq!(r.response(&r.reply(Err(Error::Busy)), 1), None);
            assert_eq!(Request { serial: 43, ..r }.response(&reply, gifts), None);
        }
    }

    #[test]
    fn fuzz_manager() {
        let mut seeds = Vec::new();
        for c in Class::ALL {
            let r = sample(c);
            seeds.push(r.encode().to_vec());
            seeds.push(r.reply(Ok(r.end - 1)).to_vec());
            seeds.push(r.reply(Err(Error::NotFound)).to_vec());
        }
        aid_mutfuzz::run("device-manager", &seeds, 4096, aid_mutfuzz::as_is, |data| {
            if let Some(q) = Request::parse(data, 0) {
                assert!(q.first < q.end && q.end <= 64 && q.serial != 0);
                assert_eq!(q.encode(), data);
            }
            if data.len() < 8 {
                return;
            }
            if let Some(q) = Request::parse(&data[..8], 0) {
                for n in 0..=4 {
                    if let Some(result) = q.response(data, n) {
                        assert_eq!(q.reply(result), data);
                        if let Ok(i) = result {
                            assert!(q.first <= i && i < q.end);
                            assert_eq!(n, q.class.gifts().len());
                        } else {
                            assert_eq!(n, 0);
                        }
                    }
                }
            }
        });
    }
}
