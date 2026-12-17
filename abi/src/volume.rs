// SPDX-License-Identifier: Apache-2.0
//! Протоколы сервиса разделов (ADR 066). Канал администратора принимает
//! Open с одним концом канала и возвращает blk::Reply. Обычный клиент видит
//! только blk::Request. Номер окна к запросам драйверу добавляет сервис.

use crate::blk::Request;

/// Сколько окон может держать один экземпляр драйвера.
pub const SESSIONS: usize = 16;
pub const CPUS: usize = 128;
const _: () = assert!(SESSIONS + 2 <= crate::port::OBSERVERS);

/// Сектора в единицах протокола blk. Номер очереди задаёт администратор.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Open {
    pub tag: u32,
    pub cpu: u16,
    pub read_only: bool,
    pub start: u64,
    pub sectors: u64,
}

impl Open {
    pub const BYTES: usize = 24;

    pub fn to_bytes(self) -> [u8; Self::BYTES] {
        let mut b = [0; Self::BYTES];
        b[..4].copy_from_slice(&self.tag.to_le_bytes());
        b[4..6].copy_from_slice(&self.cpu.to_le_bytes());
        b[6] = u8::from(self.read_only);
        b[8..16].copy_from_slice(&self.start.to_le_bytes());
        b[16..].copy_from_slice(&self.sectors.to_le_bytes());
        b
    }

    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() != Self::BYTES || b[6] > 1 || b[7] != 0 {
            return None;
        }
        let cpu = u16::from_le_bytes(b[4..6].try_into().ok()?);
        if usize::from(cpu) >= CPUS {
            return None;
        }
        Some(Self {
            tag: u32::from_le_bytes(b[..4].try_into().ok()?),
            cpu,
            read_only: b[6] == 1,
            start: u64::from_le_bytes(b[8..16].try_into().ok()?),
            sectors: u64::from_le_bytes(b[16..].try_into().ok()?),
        })
    }
}

/// Снять окно после завершения всех предшествующих запросов. Только в Route.
pub const DETACH: u32 = 6;

/// Расширение канала сервиса к драйверу. Прямые запросы v0 используют
/// отдельное окно с номером SESSIONS и сохраняют прежний формат.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Route {
    pub slot: usize,
    pub request: Request,
}

impl Route {
    pub const BYTES: usize = 8 + Request::BYTES;
    pub const DIRECT: usize = SESSIONS;

    pub fn to_bytes(self) -> Option<[u8; Self::BYTES]> {
        if self.slot >= SESSIONS {
            return None;
        }
        let mut b = [0; Self::BYTES];
        b[..4].copy_from_slice(b"WIN1");
        b[4] = self.slot as u8;
        b[8..].copy_from_slice(&self.request.to_bytes());
        Some(b)
    }

    pub fn parse(b: &[u8]) -> Option<Self> {
        if b.len() == Request::BYTES {
            return Some(Self {
                slot: Self::DIRECT,
                request: Request::from_bytes(b)?,
            });
        }
        if b.len() != Self::BYTES || &b[..4] != b"WIN1" || b[5..8] != [0; 3] {
            return None;
        }
        let slot = usize::from(b[4]);
        if slot >= SESSIONS {
            return None;
        }
        Some(Self {
            slot,
            request: Request::from_bytes(&b[8..])?,
        })
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::blk;

    const OPEN: Open = Open {
        tag: u32::MAX,
        cpu: 127,
        read_only: true,
        start: 5,
        sectors: 8,
    };

    #[test]
    fn wire_formats_remain_distinct() {
        let q = Request {
            op: blk::ATTACH,
            tag: 7,
            offset: blk::MAX_BYTES,
            ..Request::default()
        };
        assert_eq!(Open::parse(&OPEN.to_bytes()), Some(OPEN));
        assert_eq!(Open::parse(&Open { cpu: 128, ..OPEN }.to_bytes()), None);
        let direct = Route::parse(&q.to_bytes()).unwrap();
        assert_eq!(direct.slot, Route::DIRECT);
        assert!(direct.to_bytes().is_none());
        for slot in 0..SESSIONS {
            let r = Route { slot, request: q };
            let b = r.to_bytes().unwrap();
            assert_eq!(Route::parse(&b), Some(r));
            assert_eq!(Request::from_bytes(&b), None);
        }
    }

    #[test]
    fn fuzz_volume_protocol() {
        let q = Request {
            op: blk::READ,
            tag: 42,
            count: 1,
            ..Request::default()
        };
        let r = Route {
            slot: 1,
            request: q,
        };
        let seeds = [
            OPEN.to_bytes().to_vec(),
            q.to_bytes().to_vec(),
            r.to_bytes().unwrap().to_vec(),
            blk::Reply::default().to_bytes().to_vec(),
        ];
        aid_mutfuzz::run("volume", &seeds, 4000, aid_mutfuzz::as_is, |b| {
            if let Some(o) = Open::parse(b) {
                assert_eq!(b, o.to_bytes());
                assert!(usize::from(o.cpu) < CPUS);
            }
            if let Some(r) = Route::parse(b) {
                if r.slot == Route::DIRECT {
                    assert_eq!(b, r.request.to_bytes());
                } else {
                    assert!(r.slot < SESSIONS);
                    assert_eq!(b, r.to_bytes().unwrap());
                }
            }
            if let Some(reply) = blk::Reply::from_bytes(b) {
                assert_eq!(b, reply.to_bytes());
            }
        });
    }
}
