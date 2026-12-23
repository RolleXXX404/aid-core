// SPDX-License-Identifier: Apache-2.0
//! Шина PCI (12.6, ADR 035, 041, 071, 076). Сервис выбирает адреса, ядро повторяет
//! замер через собственный ECAM и проверяет каждую область перед регистрацией.

pub mod bridge;
pub mod msi;
pub mod topology;

/// Контроллер USB, который поддерживает драйвер usbkbd.
pub const NEC_XHCI: u32 = 0x0194_1033;

/// Окна памяти моста и диапазон шин для PCI_HOST_INFO.
pub const WINDOW32: u64 = 0;
pub const WINDOW64: u64 = 1;
pub const BUSES: u64 = 2;
/// Флаг окна в x3. В нём допустимы только BAR с битом Prefetchable.
pub const PREFETCH_ONLY: u64 = 1;
/// BAR у конечной функции (заголовок типа 0).
pub const BARS: usize = 6;
/// PCI_ATTACH, x2. Отказ после всех проверок для проверки отката в отладочном ядре.
pub const ATTACH_FAULT: u64 = 1;

/// Сообщение pcid → init (ADR 035, 075). Три слова LE без дескрипторов.
/// В последней записи вместо индекса стоит u32::MAX.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanRecord {
    Function { index: u32, rid: u32, ids: u32 },
    End(u32),
}

impl ScanRecord {
    pub const BYTES: usize = 12;

    pub fn to_bytes(self) -> [u8; Self::BYTES] {
        let (index, rid, ids) = match self {
            Self::Function { index, rid, ids } => (index, rid, ids),
            Self::End(count) => (u32::MAX, count, 0),
        };
        let mut b = [0; Self::BYTES];
        b[..4].copy_from_slice(&index.to_le_bytes());
        b[4..8].copy_from_slice(&rid.to_le_bytes());
        b[8..].copy_from_slice(&ids.to_le_bytes());
        b
    }

    /// RID проверяется до вычисления смещения в ECAM относительно первой шины.
    pub fn parse(b: &[u8], first: u64, last: u64) -> Option<Self> {
        let b: &[u8; Self::BYTES] = b.try_into().ok()?;
        let word = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        let (index, rid, ids) = (word(0), word(4), word(8));
        if index == u32::MAX {
            return (ids == 0).then_some(Self::End(rid));
        }
        if rid > 0xffff || !(first..=last).contains(&u64::from(rid >> 8)) || ids & 0xffff == 0xffff
        {
            return None;
        }
        Some(Self::Function { index, rid, ids })
    }
}

/// Размер 0 у отсутствующего BAR, порта или старшего слова пары.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bar {
    pub size: u64,
    pub wide: bool,
}

/// Свободный диапазон адресов на шине [base, end).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Window {
    pub base: u64,
    pub end: u64,
    pub prefetch_only: bool,
}

impl Window {
    pub fn new(base: u64, size: u64, flags: u64) -> Option<Self> {
        if flags & !PREFETCH_ONLY != 0 {
            return None;
        }
        Some(Self {
            base,
            end: base.checked_add(size)?,
            prefetch_only: flags & PREFETCH_ONLY != 0,
        })
    }

    fn accepts(self, addr: u64, bar: Bar, prefetch: bool, high: bool) -> bool {
        (!high || bar.wide)
            && (!self.prefetch_only || prefetch)
            && bar.size >= 16
            && bar.size.is_power_of_two()
            && addr.is_multiple_of(bar.size)
            && addr >= self.base
            && addr
                .checked_add(bar.size)
                .is_some_and(|top| top <= self.end && (high || top <= 1 << 32))
    }

    fn reserve(&mut self, bar: Bar, prefetch: bool, high: bool) -> Option<u64> {
        let addr = self.base.checked_next_multiple_of(bar.size)?;
        if !self.accepts(addr, bar, prefetch, high) {
            return None;
        }
        self.base = addr + bar.size;
        Some(addr)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Windows {
    pub low: Window,
    pub high: Window,
}

impl Windows {
    /// Для принятой области — верхнее ли окно и смещение в нём.
    pub fn offset(self, addr: u64, bar: Bar, prefetch: bool) -> Option<(bool, u64)> {
        if self.low.accepts(addr, bar, prefetch, false) {
            Some((false, addr - self.low.base))
        } else if self.high.accepts(addr, bar, prefetch, true) {
            Some((true, addr - self.high.base))
        } else {
            None
        }
    }
}

/// Доступ к шести словам BAR при выключенном декодировании функции.
pub trait BarIo {
    fn read(&self, i: usize) -> Option<u32>;
    fn write(&self, i: usize, value: u32) -> bool;
}

/// Значения регистров до замера и размеры областей.
pub struct Probe {
    saved: [u32; BARS],
    bars: [Bar; BARS],
    count: usize,
}

/// Порт занимает одно слово. Из BAR памяти поддерживаются типы 00 и 10.
fn words(i: usize, value: u32) -> Option<usize> {
    match value & 7 {
        4 if i + 1 < BARS => Some(2),
        0 | 1 | 3 | 5 | 7 => Some(1),
        _ => None,
    }
}

impl Probe {
    /// Замер пары идёт сразу с двумя выставленными масками. Восстановление
    /// обоих слов обязательно и при отказе записи или чтения второго.
    pub fn read(io: &impl BarIo) -> Option<Self> {
        Self::read_words(io, BARS)
    }

    /// У заголовка типа 1 после двух слов BAR идёт регистр номеров шин.
    /// Даже неверный тип второго слова не должен привести к его записи.
    pub fn read_port(io: &impl BarIo) -> Option<Self> {
        Self::read_words(io, 2)
    }

    fn read_words(io: &impl BarIo, count: usize) -> Option<Self> {
        let mut saved = [0; BARS];
        for (i, v) in saved.iter_mut().enumerate().take(count) {
            *v = io.read(i)?;
        }
        let mut masks = [0; BARS];
        let mut i = 0;
        while i < count {
            let n = words(i, saved[i])?;
            if i + n > count {
                return None;
            }
            if saved[i] & 1 == 0 {
                let mut ok = (i..i + n).all(|j| io.write(j, u32::MAX));
                if ok {
                    for (j, mask) in masks.iter_mut().enumerate().skip(i).take(n) {
                        match io.read(j) {
                            Some(v) => *mask = v,
                            None => ok = false,
                        }
                    }
                }
                for j in (i..i + n).rev() {
                    ok &= io.write(j, saved[j]);
                }
                if !ok || !(i..i + n).all(|j| io.read(j) == Some(saved[j])) {
                    return None;
                }
            }
            i += n;
        }
        let mut probe = Self::decode(saved, masks)?;
        probe.count = count;
        Some(probe)
    }

    fn decode(saved: [u32; BARS], masks: [u32; BARS]) -> Option<Self> {
        let mut bars = [Bar::default(); BARS];
        let mut i = 0;
        while i < BARS {
            let n = words(i, saved[i])?;
            if saved[i] & 1 == 0 && (saved[i] != 0 || masks[i] != 0) {
                if saved[i] & 15 != masks[i] & 15 {
                    return None;
                }
                let wide = n == 2;
                let hi = if wide { masks[i + 1] } else { u32::MAX };
                let mask = (u64::from(hi) << 32) | u64::from(masks[i] & !15);
                let size = mask.wrapping_neg();
                if !size.is_power_of_two() || !wide && size >= 1 << 32 {
                    return None;
                }
                bars[i] = Bar { size, wide };
            }
            i += n;
        }
        Some(Self {
            saved,
            bars,
            count: BARS,
        })
    }

    pub fn bars(&self) -> &[Bar; BARS] {
        &self.bars
    }

    pub fn address(&self, i: usize) -> Option<u64> {
        let bar = self.bars.get(i).filter(|b| b.size != 0)?;
        let hi = if bar.wide { *self.saved.get(i + 1)? } else { 0 };
        Some((u64::from(hi) << 32) | u64::from(self.saved[i] & !15))
    }

    pub fn prefetch(&self, i: usize) -> bool {
        self.saved.get(i).is_some_and(|v| v & 8 != 0)
    }

    /// Расчёт на копии обоих окон. Сначала пробуем широкую область в верхнем
    /// окне, при отсутствии места или несовместимом типе — в нижнем.
    pub fn place(&self, mut windows: Windows) -> Option<([u64; BARS], Windows)> {
        let mut at = [0; BARS];
        for (i, &bar) in self.bars.iter().enumerate() {
            if bar.size == 0 {
                continue;
            }
            if bar.wide && self.bars.get(i + 1) != Some(&Bar::default()) {
                return None;
            }
            let prefetch = self.prefetch(i);
            at[i] = windows
                .high
                .reserve(bar, prefetch, true)
                .or_else(|| windows.low.reserve(bar, prefetch, false))?;
        }
        Some((at, windows))
    }

    /// Запись с обратным чтением, в том числе старших 32 бит. При отказе
    /// вызывающий возвращает весь набор через restore.
    pub fn program(&self, io: &impl BarIo, at: &[u64; BARS]) -> bool {
        for (i, &bar) in self.bars.iter().enumerate().filter(|(_, b)| b.size != 0) {
            let lo = at[i] as u32 | (self.saved[i] & 15);
            let hi = (at[i] >> 32) as u32;
            if !at[i].is_multiple_of(bar.size)
                || (!bar.wide && hi != 0)
                || !io.write(i, lo)
                || (bar.wide && !io.write(i + 1, hi))
                || io.read(i) != Some(lo)
                || (bar.wide && io.read(i + 1) != Some(hi))
            {
                return false;
            }
        }
        true
    }

    pub fn restore(&self, io: &impl BarIo) -> bool {
        let mut ok = true;
        for (i, b) in self.bars.iter().enumerate().filter(|(_, b)| b.size != 0) {
            if b.wide {
                ok &= io.write(i + 1, self.saved[i + 1]);
            }
            ok &= io.write(i, self.saved[i]);
        }
        ok && (0..self.count).all(|i| io.read(i) == Some(self.saved[i]))
    }
}

/// Расчёт для одного 32-битного окна.
pub fn place_bars(bars: &[Bar; BARS], next: u64, end: u64) -> Option<([u64; BARS], u64)> {
    let probe = Probe {
        saved: [0; BARS],
        bars: *bars,
        count: BARS,
    };
    let (at, windows) = probe.place(Windows {
        low: Window::new(next, end.checked_sub(next)?, 0)?,
        high: Window::default(),
    })?;
    Some((at, windows.low.base))
}

#[cfg(test)]
mod tests;
