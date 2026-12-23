// SPDX-License-Identifier: Apache-2.0
//! Стандартные возможности MSI и MSI-X заголовка типа 0 (ADR 077).
//! Номера BAR и границы таблиц проверяются до первого доступа к MMIO.
#![forbid(unsafe_code)]

use super::BARS;

pub const ENABLE: u32 = 1 << 31;
pub const FUNCTION_MASK: u32 = 1 << 30;
pub const VECTOR_MASK: u32 = 1;
pub const ENTRY_BYTES: u64 = 16;

/// Регистры MSI лежат в конфигурационном пространстве.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Msi {
    pub cap: u8,
    pub wide: bool,
    pub masking: bool,
}

/// Младшие три бита обозначают BAR. Смещение в нём кратно 8.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Area(u32);

impl Area {
    fn bar(self) -> usize {
        (self.0 & 7) as usize
    }

    fn start(self) -> u64 {
        u64::from(self.0 & !7)
    }

    fn fits(self, len: u64, sizes: &[u64; BARS]) -> bool {
        sizes
            .get(self.bar())
            .is_some_and(|&size| self.start() + len <= size)
    }
}

/// Таблица из 1…2048 записей и массив битов ожидающих событий (PBA).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Msix {
    pub cap: u8,
    pub count: u16,
    table: Area,
    pending: Area,
}

impl Msix {
    fn table_len(self) -> u64 {
        u64::from(self.count) * ENTRY_BYTES
    }

    fn pending_len(self) -> u64 {
        u64::from(self.count).div_ceil(64) * 8
    }

    /// Старшее слово 64-битного BAR и I/O BAR имеют размер 0.
    pub fn valid(self, sizes: &[u64; BARS]) -> bool {
        self.table.fits(self.table_len(), sizes)
            && self.pending.fits(self.pending_len(), sizes)
            && (self.table.bar() != self.pending.bar()
                || self.table.start() + self.table_len() <= self.pending.start()
                || self.pending.start() + self.pending_len() <= self.table.start())
    }

    /// Байтовый адрес записи внутри соответствующего BAR.
    pub fn entry(self, event: u16) -> Option<(usize, u64)> {
        (event < self.count).then(|| {
            (
                self.table.bar(),
                self.table.start() + u64::from(event) * ENTRY_BYTES,
            )
        })
    }

    /// Запрещены в том числе обращения через границу таблицы.
    pub fn protected(self, bar: usize, off: u64, width: u64) -> bool {
        let Some(end) = off.checked_add(width) else {
            return true;
        };
        [
            (self.table, self.table_len()),
            (self.pending, self.pending_len()),
        ]
        .into_iter()
        .any(|(a, len)| a.bar() == bar && off < a.start() + len && end > a.start())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Interrupts {
    pub msi: Option<Msi>,
    pub msix: Option<Msix>,
}

impl Interrupts {
    /// Конец цепочки обязателен. Все прочитанные заголовки и тела MSI и
    /// MSI-X занимают непересекающиеся слова, независимо от порядка ссылок.
    pub fn read(mut read: impl FnMut(usize) -> Option<u32>) -> Option<Self> {
        let mut result = Self::default();
        if read(4)? & (1 << 20) == 0 {
            return Some(result);
        }
        let mut at = (read(0x34)? & 0xff) as usize;
        let mut occupied = 0u64;
        for _ in 0..48 {
            if !(0x40..=0xfc).contains(&at) || !at.is_multiple_of(4) {
                return None;
            }
            let cap = read(at)?;
            let words = match cap & 0xff {
                5 if result.msi.is_none() => {
                    let wide = cap & (1 << 23) != 0;
                    let masking = cap & (1 << 24) != 0;
                    result.msi = Some(Msi {
                        cap: at as u8,
                        wide,
                        masking,
                    });
                    3 + usize::from(wide) + 2 * usize::from(masking)
                }
                0x11 if result.msix.is_none() => 3,
                5 | 0x11 | 0xff => return None,
                _ => 1,
            };
            if at + words * 4 > 0x100 {
                return None;
            }
            let mask = ((1u64 << words) - 1) << (at / 4);
            if occupied & mask != 0 {
                return None;
            }
            occupied |= mask;
            if cap & 0xff == 0x11 {
                result.msix = Some(Msix {
                    cap: at as u8,
                    count: ((cap >> 16) & 0x7ff) as u16 + 1,
                    table: Area(read(at + 4)?),
                    pending: Area(read(at + 8)?),
                });
            }
            at = ((cap >> 8) & 0xff) as usize;
            if at == 0 {
                return Some(result);
            }
        }
        None
    }
}

#[cfg(test)]
mod tests;
