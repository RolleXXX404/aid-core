// SPDX-License-Identifier: Apache-2.0
//! Корневой порт PCIe с одной конечной функцией. Номера шин и адреса
//! выбирает pcid. Для проверки границ ядро заново читает ECAM (ADR 076).
#![forbid(unsafe_code)]

use super::{BARS, Bar, Probe, Window, Windows};
use crate::Error;

pub const BUS_NUMBERS: usize = 0x18;
pub const MEMORY: usize = 0x20;
pub const PREFETCH: usize = 0x24;
pub const PREFETCH_BASE_HI: usize = 0x28;
pub const PREFETCH_LIMIT_HI: usize = 0x2c;
const GRANULE: u64 = 1 << 20;
const PREF64: u32 = 0x0001_0001;

/// Source Validation, Translation Blocking, оба P2P Redirect и Upstream
/// Forwarding. Direct Translated P2P не включаем.
pub const ACS_REQUIRED: u32 = 0x1f;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootPort {
    /// Слово ACS Capability / Control.
    pub acs: usize,
    /// Доступны старшие регистры предвыбираемого окна.
    pub wide: bool,
}

impl RootPort {
    /// Обе цепочки capability задаёт устройство. Адреса проверяются до
    /// каждого чтения. Повреждённая или зацикленная цепочка не даёт порт.
    pub fn inspect(mut read: impl FnMut(usize) -> Option<u32>) -> Option<Self> {
        if read(0x08)? >> 8 != 0x060400
            || read(0x0c)? >> 16 & 0x7f != 1
            || read(0x04)? & (1 << 20) == 0
            || read(0x38)? & 1 != 0
            || read(0x3c)? >> 16 & 0x5c != 0
        {
            return None;
        }
        let mut at = (read(0x34)? & 0xff) as usize;
        let mut root = false;
        for _ in 0..48 {
            if at == 0 {
                break;
            }
            if !(0x40..=0xfc).contains(&at) || !at.is_multiple_of(4) {
                return None;
            }
            let cap = read(at)?;
            match cap & 0xff {
                // Express Capabilities Register, Device/Port Type = Root Port.
                0x10 if !root && (cap >> 20) & 15 == 4 && (cap >> 16) & 15 != 0 => root = true,
                0x10 => return None,
                // До передачи порта прерывания самого моста должны быть выключены.
                0x05 if cap & (1 << 16) != 0 => return None,
                0x11 if cap & (1 << 31) != 0 => return None,
                _ => {}
            }
            at = ((cap >> 8) & 0xff) as usize;
        }
        if !root || at != 0 {
            return None;
        }
        let wide = match read(PREFETCH)? & 0x000f_000f {
            0 => false,
            PREF64 => true,
            _ => return None,
        };
        // Один бит на каждое 32-битное слово ECAM. Указатель может идти
        // и назад. Регистр ACS, в который будем писать, не должен оказаться
        // заголовком ни до, ни после ACS в цепочке.
        let mut occupied = [0u64; 16];
        let mut reserve = |off: usize| {
            if !(0x100..=0xffc).contains(&off) || !off.is_multiple_of(4) {
                return false;
            }
            let index = off / 4;
            let word = &mut occupied[index / 64];
            let bit = 1u64 << (index % 64);
            let free = *word & bit == 0;
            *word |= bit;
            free
        };
        let mut acs = None;
        at = 0x100;
        for _ in 0..48 {
            if !reserve(at) {
                return None;
            }
            let cap = read(at)?;
            if cap == 0 || cap == u32::MAX {
                return None;
            }
            if cap & 0xffff == 0x0d {
                if acs.is_some() || cap >> 16 & 0xf != 1 || !reserve(at + 4) {
                    return None;
                }
                let bits = read(at + 4)?;
                if bits == u32::MAX || bits & ACS_REQUIRED != ACS_REQUIRED {
                    return None;
                }
                acs = Some(at + 4);
            }
            at = (cap >> 20) as usize;
            if at == 0 {
                return Some(Self { acs: acs?, wide });
            }
        }
        None
    }
}

/// Мост с нулевыми Secondary и Subordinate ещё не имеет маршрута.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Buses {
    pub secondary: u8,
    pub subordinate: u8,
}

impl Buses {
    pub fn decode(first: u8, last: u8, word: u32) -> Option<Self> {
        let [primary, secondary, subordinate, _] = word.to_le_bytes();
        if first > last {
            return None;
        }
        if secondary == 0 && subordinate == 0 && (primary == 0 || primary == first) {
            return Some(Self::default());
        }
        (primary == first && first < secondary && secondary <= subordinate && subordinate <= last)
            .then_some(Self {
                secondary,
                subordinate,
            })
    }

    /// Программируем один переход, сохраняя Secondary Latency Timer.
    pub fn single(first: u8, secondary: u8, original: u32) -> u32 {
        u32::from_le_bytes([first, secondary, secondary, (original >> 24) as u8])
    }
}

/// Занятые диапазоны всех портов одного хоста, включая резервные шины
/// прошивки. Пересечение отклоняется целиком.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BusMap([u64; 4]);

impl BusMap {
    pub const EMPTY: Self = Self([0; 4]);

    fn used(&self, bus: u8) -> bool {
        self.0[usize::from(bus / 64)] & (1 << (bus % 64)) != 0
    }

    pub fn insert(&mut self, b: Buses) -> bool {
        if b.secondary == 0 {
            return b.subordinate == 0;
        }
        if b.secondary > b.subordinate || (b.secondary..=b.subordinate).any(|n| self.used(n)) {
            return false;
        }
        for n in b.secondary..=b.subordinate {
            self.0[usize::from(n / 64)] |= 1 << (n % 64);
        }
        true
    }

    pub fn next(&self, first: u8, last: u8) -> Option<u8> {
        (first.checked_add(1)?..=last).find(|&n| !self.used(n))
    }

    /// Только для одиночной шины, выданной пустому порту на время опроса.
    pub fn release(&mut self, n: u8) {
        self.0[usize::from(n / 64)] &= !(1 << (n % 64));
    }
}

/// Только шина непосредственно за Root Port, без ARI, коммутаторов
/// и многофункциональных устройств с общим путём DMA.
pub fn single_endpoint(ids: u32, header: u32, class: u32) -> bool {
    !matches!(ids & 0xffff, 0 | 0xffff)
        && header >> 16 & 0xff == 0
        && class != u32::MAX
        && !matches!(class >> 24, 0x03 | 0x06)
}

/// Локальные BAR порта занимают верхний край свободного места. Обычные
/// функции с нижнего края сохраняют свои адреса и при появлении порта.
fn tail(w: &mut Window, bar: Bar, prefetch: bool, high: bool) -> Option<u64> {
    let base = w.end.checked_sub(bar.size)? & !(bar.size - 1);
    if !w.accepts(base, bar, prefetch, high) {
        return None;
    }
    w.end = base;
    Some(base)
}

impl Probe {
    pub fn place_port(&self, mut free: Windows) -> Option<([u64; BARS], Windows)> {
        if self.count != 2 {
            return None;
        }
        let mut at = [0; BARS];
        for (i, &bar) in self.bars.iter().enumerate().filter(|(_, b)| b.size != 0) {
            at[i] = tail(&mut free.high, bar, self.prefetch(i), true)
                .or_else(|| tail(&mut free.low, bar, self.prefetch(i), false))?;
        }
        Some((at, free))
    }

    /// Окно Memory у порта всегда 32-битное. В верхнее окно пересылки
    /// можно поместить только 64-битные Prefetchable BAR. Вниз округляем
    /// свободный конец, вверх — начало и расход, включая последний неполный МиБ.
    pub fn place_behind(&self, mut free: Windows, wide: bool) -> Option<([u64; BARS], Windows)> {
        let align = |mut w: Window| {
            w.base = w.base.checked_next_multiple_of(GRANULE).unwrap_or(w.end);
            w.end &= !(GRANULE - 1);
            w
        };
        let mut avail = Windows {
            low: align(free.low),
            high: Window::default(),
        };
        if wide {
            avail.high = align(free.high);
            avail.high.prefetch_only = true;
        }
        let (at, after) = self.place(avail)?;
        if after == avail {
            return None;
        }
        if after.low.base != avail.low.base {
            free.low.base = after.low.base.checked_next_multiple_of(GRANULE)?;
        }
        if after.high.base != avail.high.base {
            free.high.base = after.high.base.checked_next_multiple_of(GRANULE)?;
        }
        Some((at, free))
    }
}

/// Полуоткрытая область в адресах PCI данного хоста.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Span {
    start: u64,
    end: u64,
}

impl Span {
    const EMPTY: Self = Self { start: 0, end: 0 };

    fn overlaps(self, b: Self) -> bool {
        self.start < self.end && b.start < b.end && self.start < b.end && b.start < self.end
    }

    fn cover(&mut self, b: Self) -> Result<(), Error> {
        let start = b.start & !(GRANULE - 1);
        self.start = if *self == Self::EMPTY {
            start
        } else {
            self.start.min(start)
        };
        self.end = self.end.max(
            b.end
                .checked_next_multiple_of(GRANULE)
                .ok_or(Error::OutOfRange)?,
        );
        Ok(())
    }

    fn within(self, w: Window) -> bool {
        self == Self::EMPTY || (self.start >= w.base && self.end <= w.end)
    }

    fn registers(self) -> (u32, u32, u32) {
        if self == Self::EMPTY {
            // Base > Limit. Важно и для неиспользуемого окна прошивки.
            return (0xfff0, 0, 0);
        }
        let limit = self.end - 1;
        let pair = ((self.start >> 16) as u32 & 0xfff0) | (limit as u32 & 0xfff0_0000);
        (pair, (self.start >> 32) as u32, (limit >> 32) as u32)
    }
}

/// Зарезервированные адреса. Для корневой функции это все её BAR.
/// Для порта — два полных окна пересылки и до двух собственных BAR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resources([Span; BARS]);

impl Resources {
    pub const EMPTY: Self = Self([Span::EMPTY; BARS]);

    pub fn overlaps(&self, other: &Self) -> bool {
        self.0
            .iter()
            .any(|a| other.0.iter().any(|b| a.overlaps(*b)))
    }

    pub fn bars(p: &Probe, host: Windows) -> Result<Self, Error> {
        let mut out = Self::EMPTY;
        for (i, &bar) in p.bars.iter().enumerate().filter(|(_, b)| b.size != 0) {
            let start = p.address(i).ok_or(Error::InvalidArgs)?;
            host.offset(start, bar, p.prefetch(i))
                .ok_or(Error::OutOfRange)?;
            let span = Span {
                start,
                end: start.checked_add(bar.size).ok_or(Error::OutOfRange)?,
            };
            if out.0[..i].iter().any(|s| s.overlaps(span)) {
                return Err(Error::Busy);
            }
            out.0[i] = span;
        }
        Ok(out)
    }
}

/// Регистры Memory, Prefetchable, Prefetchable Base Upper, Limit Upper.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forward {
    pub resources: Resources,
    pub registers: [u32; 4],
}

impl Forward {
    /// При регистрации всё восстанавливаем из независимо измеренных BAR.
    /// Адреса расширяются до границ МиБ до проверки пересечений.
    pub fn checked(
        host: Windows,
        endpoint: &Probe,
        port: &Probe,
        wide: bool,
    ) -> Result<Self, Error> {
        if port.count != 2 || endpoint.count != BARS {
            return Err(Error::InvalidArgs);
        }
        let local = Resources::bars(port, host)?;
        let bars = Resources::bars(endpoint, host)?;
        let mut resources = Resources::EMPTY;
        for (i, &span) in bars
            .0
            .iter()
            .enumerate()
            .filter(|(_, s)| **s != Span::EMPTY)
        {
            let high = !span.within(host.low);
            if high && (!wide || !endpoint.prefetch(i)) {
                return Err(Error::OutOfRange);
            }
            resources.0[usize::from(high)].cover(span)?;
        }
        let [mem, pref, ..] = resources.0;
        if mem == Span::EMPTY && pref == Span::EMPTY {
            return Err(Error::InvalidArgs);
        }
        if !mem.within(host.low) || mem.end > 1 << 32 || !pref.within(host.high) {
            return Err(Error::OutOfRange);
        }
        if mem.overlaps(pref) || resources.overlaps(&local) {
            return Err(Error::Busy);
        }
        resources.0[2..4].copy_from_slice(&local.0[..2]);
        let (pref, base, limit) = pref.registers();
        Ok(Self {
            resources,
            registers: [
                mem.registers().0,
                pref | if wide { PREF64 } else { 0 },
                base,
                limit,
            ],
        })
    }
}

/// Результат настройки при выключенном COMMAND. Если восстановление
/// не подтвердилось, нельзя выдавать новые области из окон этого хоста.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallError {
    Rejected(Error),
    Unconfirmed,
}

impl RootPort {
    /// Сохранить регистры порта, записать и сверить окна и ACS, затем
    /// опубликовать функцию. На всём пути вызывающий удерживает блокировку
    /// хоста. В случае ошибки публикации возвращаются все прежние значения.
    pub fn install<T>(
        self,
        read: impl Fn(usize) -> u32,
        write: impl Fn(usize, u32),
        windows: [u32; 4],
        publish: impl FnOnce() -> Result<T, Error>,
    ) -> Result<T, InstallError> {
        use InstallError::{Rejected, Unconfirmed};
        if read(4) & 7 != 0 {
            return Err(Rejected(Error::BadState));
        }
        let offsets = [
            self.acs,
            MEMORY,
            PREFETCH,
            PREFETCH_BASE_HI,
            PREFETCH_LIMIT_HI,
        ];
        let count = if self.wide { 5 } else { 3 };
        let snapshot = || {
            let mut values = [0; 5];
            for i in 0..count {
                values[i] = read(offsets[i]);
            }
            // Младшее слово ACS — только для чтения.
            values[0] &= 0xffff_0000;
            values
        };
        let apply = |values: [u32; 5]| {
            for i in 0..count {
                write(offsets[i], values[i]);
            }
            snapshot() == values
        };
        let old = snapshot();
        let mut next = [0; 5];
        next[0] = ACS_REQUIRED << 16;
        next[1..count].copy_from_slice(&windows[..count - 1]);
        let result = if apply(next) {
            publish()
        } else {
            Err(Error::BadState)
        };
        match result {
            Ok(value) => Ok(value),
            Err(reason) if apply(old) => Err(Rejected(reason)),
            Err(_) => Err(Unconfirmed),
        }
    }
}

#[cfg(test)]
mod tests;
