// SPDX-License-Identifier: Apache-2.0
//! Раздел диска проверяется один раз при открытии канала. На каждый запрос
//! вычисляется физический сектор. Доступ к устройству остаётся у драйвера.

use aid_abi::{
    Error,
    blk::{self, Reply, Request},
    volume::{CPUS, Open, SESSIONS},
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Partition {
    start: u64,
    sectors: u64,
    block_flags: u64,
    cpu: usize,
}

impl Partition {
    pub fn new(open: Open, capacity: u64, block_flags: u64) -> Result<Self, Error> {
        if open.sectors == 0 || usize::from(open.cpu) >= CPUS {
            return Err(Error::InvalidArgs);
        }
        if open
            .start
            .checked_add(open.sectors)
            .is_none_or(|v| v > capacity)
        {
            return Err(Error::OutOfRange);
        }
        let block_flags = block_flags | if open.read_only { blk::F_RO << 32 } else { 0 };
        Ok(Self {
            start: open.start,
            sectors: open.sectors,
            block_flags,
            cpu: usize::from(open.cpu),
        })
    }

    pub fn overlaps(self, other: Self) -> bool {
        self.start < other.start + other.sectors && other.start < self.start + self.sectors
    }

    pub fn info(self, tag: u32) -> Reply {
        Reply {
            tag,
            status: 0,
            a: self.sectors,
            b: self.block_flags,
        }
    }

    /// INFO тоже проходит через канал драйвера, чтобы не обогнать барьер.
    /// В ответе сервис подставляет ёмкость раздела и режим доступа.
    pub fn translate(self, mut q: Request, caps: usize) -> Result<Request, Error> {
        if caps != usize::from(q.op == blk::ATTACH) {
            return Err(Error::InvalidArgs);
        }
        match q.op {
            blk::READ | blk::WRITE => {
                let count = u64::from(q.count);
                if count == 0 || count > blk::MAX_BYTES / blk::SECTOR {
                    return Err(Error::InvalidArgs);
                }
                if q.op == blk::WRITE && (self.block_flags >> 32) & blk::F_RO != 0 {
                    return Err(Error::AccessDenied);
                }
                if q.sector
                    .checked_add(count)
                    .is_none_or(|end| end > self.sectors)
                {
                    return Err(Error::OutOfRange);
                }
                // Инвариант new и граница запроса гарантируют отсутствие переполнения.
                q.sector += self.start;
            }
            blk::INFO | blk::ATTACH | blk::FLUSH => {}
            _ => return Err(Error::NotSupported),
        }
        Ok(q)
    }
}

/// Очереди активных каналов по ЦП-ядрам. Сами запросы ждут в каналах ядра.
/// Один ход на ЦП-ядро, внутри ядра один ход на клиента. Флаг готовности
/// сбрасывается при выборе. За новым ходом канал встаёт в хвост.
pub struct Queues {
    ready: [u16; CPUS],
    next: [u8; CPUS],
    cpu: usize,
}

const _: () = assert!(SESSIONS == u16::BITS as usize);

impl Default for Queues {
    fn default() -> Self {
        Self {
            ready: [0; CPUS],
            next: [0; CPUS],
            cpu: 0,
        }
    }
}

impl Queues {
    pub fn set(&mut self, p: Partition, slot: usize) {
        self.ready[p.cpu] |= 1 << slot;
    }

    pub fn remove(&mut self, p: Partition, slot: usize) {
        self.ready[p.cpu] &= !(1 << slot);
    }

    pub fn take(&mut self) -> Option<usize> {
        for _ in 0..CPUS {
            let cpu = self.cpu;
            self.cpu = (cpu + 1) % CPUS;
            let mask = self.ready[cpu];
            if mask == 0 {
                continue;
            }
            let start = u32::from(self.next[cpu]);
            let i = (start + mask.rotate_right(start).trailing_zeros()) as usize % SESSIONS;
            self.ready[cpu] &= !(1 << i);
            self.next[cpu] = ((i + 1) % SESSIONS) as u8;
            return Some(i);
        }
        None
    }
}

/// Таблица выдачи на весь канал драйвера. Совпадающие метки разных
/// клиентов и завершения не по порядку не меняют получателя ответа.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Ticket {
    pub client: usize,
    pub original: u32,
    pub op: u32,
}

#[derive(Default)]
pub struct Flights {
    slots: [Option<(u32, Ticket)>; blk::MAX_INFLIGHT],
    next: u32,
}

impl Flights {
    pub fn full(&self) -> bool {
        self.slots.iter().all(Option::is_some)
    }

    pub fn issue(&mut self, t: Ticket) -> Option<u32> {
        let slot = self.slots.iter().position(Option::is_none)?;
        // Даже при обороте счётчика новая метка не совпадает с занятой.
        for _ in 0..=blk::MAX_INFLIGHT {
            self.next = self.next.wrapping_add(1);
            if !self.slots.iter().flatten().any(|&(n, _)| n == self.next) {
                self.slots[slot] = Some((self.next, t));
                return Some(self.next);
            }
        }
        None
    }

    pub fn done(&mut self, tag: u32) -> Option<Ticket> {
        let hit = self
            .slots
            .iter_mut()
            .find(|t| t.is_some_and(|(n, _)| n == tag))?;
        hit.take().map(|(_, t)| t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aid_abi::volume::DETACH;

    const OPEN: Open = Open {
        tag: 1,
        cpu: 0,
        start: 17,
        sectors: 2,
        read_only: false,
    };
    const SECTOR: u64 = blk::SECTOR;

    #[test]
    fn only_a_valid_subrange_is_visible() {
        let p = Partition::new(OPEN, 19, SECTOR).unwrap();
        let next = |start| Partition::new(Open { start, ..OPEN }, 24, SECTOR).unwrap();
        assert!(p.overlaps(next(16)) && p.overlaps(next(17)) && p.overlaps(next(18)));
        assert!(!p.overlaps(next(15)) && !p.overlaps(next(19)));
        assert_eq!(Partition::new(OPEN, 18, SECTOR), Err(Error::OutOfRange));
        let bad = Open {
            start: u64::MAX,
            ..OPEN
        };
        assert_eq!(
            Partition::new(bad, u64::MAX, SECTOR),
            Err(Error::OutOfRange)
        );
        let read = Request {
            op: blk::READ,
            tag: 1,
            count: 2,
            ..Request::default()
        };
        assert_eq!(p.translate(read, 0).unwrap().sector, 17);
        for sector in [1, 2, u64::MAX] {
            assert_eq!(
                p.translate(Request { sector, ..read }, 0),
                Err(Error::OutOfRange)
            );
        }
        assert_eq!(p.translate(read, 1), Err(Error::InvalidArgs));
        assert_eq!(
            p.translate(Request { op: DETACH, ..read }, 0),
            Err(Error::NotSupported)
        );
        assert_eq!(
            p.translate(
                Request {
                    op: blk::ATTACH,
                    ..read
                },
                0
            ),
            Err(Error::InvalidArgs)
        );
        for (ro, flags) in [(true, SECTOR), (false, SECTOR | (blk::F_RO << 32))] {
            let p = Partition::new(
                Open {
                    read_only: ro,
                    ..OPEN
                },
                20,
                flags,
            )
            .unwrap();
            assert_eq!(p.info(17).b >> 32, blk::F_RO);
            assert_eq!(
                p.translate(
                    Request {
                        op: blk::WRITE,
                        ..read
                    },
                    0
                ),
                Err(Error::AccessDenied)
            );
        }
    }

    #[test]
    fn queues_rotate_cores_and_channels() {
        let a = Partition::new(OPEN, 19, SECTOR).unwrap();
        let b = Partition::new(Open { cpu: 127, ..OPEN }, 19, SECTOR).unwrap();
        let mut queues = Queues::default();
        for n in [15, 2, 0] {
            queues.set(a, n);
        }
        for want in [0, 3, 2, 3, 15, 3, 0, 3] {
            queues.set(b, 3);
            let slot = queues.take().unwrap();
            assert_eq!(slot, want);
            if slot != 3 {
                queues.set(a, slot);
            }
        }
        for n in [0, 15, 2] {
            queues.remove(a, n);
        }
        assert_eq!(queues.take(), None);
    }

    #[test]
    fn backpressure_and_wrap_preserve_live_tags() {
        let mut f = Flights {
            next: u32::MAX - 2,
            ..Flights::default()
        };
        let request = |client| Ticket {
            client,
            original: 1,
            op: blk::READ,
        };
        let tags: [u32; blk::MAX_INFLIGHT] = core::array::from_fn(|i| f.issue(request(i)).unwrap());
        assert_eq!(tags[2], 0);
        assert!(f.full());
        assert_eq!(f.issue(request(4)), None);
        assert_eq!(f.done(tags[6]), Some(request(6)));
        assert_eq!(f.done(tags[6]), None);
        f.next = u32::MAX;
        let new = f.issue(request(7)).unwrap();
        assert!(!tags[..6].contains(&new));
        assert_eq!(f.done(new), Some(request(7)));
        for i in (0..tags.len()).rev().filter(|&i| i != 6) {
            assert_eq!(f.done(tags[i]), Some(request(i)));
        }
        assert!(!f.full());
    }
}
