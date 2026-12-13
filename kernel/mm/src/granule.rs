// SPDX-License-Identifier: Apache-2.0
//! Гранула трансляции и геометрия таблиц страниц (раздел 7.5).

/// Размер базовой страницы. 64K пока не нужна (профиль больших серверов).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Granule {
    K4,
    K16,
}

impl Granule {
    pub const fn shift(self) -> u32 {
        match self {
            Granule::K4 => 12,
            Granule::K16 => 14,
        }
    }

    pub const fn size(self) -> u64 {
        1 << self.shift()
    }

    pub const fn name(self) -> &'static str {
        match self {
            Granule::K4 => "4K",
            Granule::K16 => "16K",
        }
    }

    /// Битов индекса на уровень: 9 у 4K, 11 у 16K (таблица — ровно одна страница).
    pub const fn bits_per_level(self) -> u32 {
        self.shift() - 3
    }

    pub const fn entries(self) -> usize {
        1 << self.bits_per_level()
    }

    /// Разрядность VA по умолчанию: 48 бит (4 уровня) у 4K, 47 бит (3 уровня) у 16K.
    pub const fn default_va_bits(self) -> u32 {
        match self {
            Granule::K4 => 48,
            Granule::K16 => 47,
        }
    }

    pub const fn levels(self, va_bits: u32) -> u32 {
        (va_bits - self.shift()).div_ceil(self.bits_per_level())
    }

    /// Номер верхнего уровня (0..=3).
    pub const fn start_level(self, va_bits: u32) -> u32 {
        4 - self.levels(va_bits)
    }

    /// Сдвиг адреса, с которого начинается индекс уровня.
    pub const fn level_shift(self, level: u32) -> u32 {
        self.shift() + self.bits_per_level() * (3 - level)
    }

    /// Сколько памяти покрывает одна запись уровня.
    pub const fn level_size(self, level: u32) -> u64 {
        1 << self.level_shift(level)
    }

    /// Можно ли блок на уровне без LPA2: у 4K — L1 (1 ГиБ) и L2 (2 МиБ), у 16K — L2 (32 МиБ).
    pub const fn block_allowed(self, level: u32) -> bool {
        match self {
            Granule::K4 => level == 1 || level == 2,
            Granule::K16 => level == 2,
        }
    }

    /// Индекс записи для VA. У верхнего уровня таблица может быть неполной.
    pub const fn index(self, va: u64, level: u32, va_bits: u32) -> usize {
        let shift = self.level_shift(level);
        let bits = if level == self.start_level(va_bits) {
            va_bits - shift
        } else {
            self.bits_per_level()
        };
        ((va >> shift) & ((1u64 << bits) - 1)) as usize
    }

    /// Уровни и индексы записей для VA — от верхнего уровня до 3, как `index` на каждом, но
    /// геометрия (верхний уровень, сдвиг, маска) считается один раз: обход таблиц — горячий
    /// путь чтения и записи памяти программ ядром (AID Labs, H20).
    #[inline]
    pub fn walk(self, va: u64, va_bits: u32) -> Walk {
        let level = self.start_level(va_bits);
        let shift = self.level_shift(level);
        Walk {
            va,
            level,
            shift,
            mask: (1u64 << (va_bits - shift)) - 1,
            step: self.bits_per_level(),
        }
    }

    /// Поле TCR.TG0 (кодировки TG0 и TG1 у Arm разные).
    pub const fn tcr_tg0(self) -> u64 {
        match self {
            Granule::K4 => 0b00 << 14,
            Granule::K16 => 0b10 << 14,
        }
    }

    /// Поле TCR.TG1.
    pub const fn tcr_tg1(self) -> u64 {
        match self {
            Granule::K4 => 0b10 << 30,
            Granule::K16 => 0b01 << 30,
        }
    }
}

/// Обход уровней таблиц для одного VA (`Granule::walk`): (уровень, индекс записи).
#[derive(Clone, Copy, Debug)]
pub struct Walk {
    va: u64,
    level: u32,
    shift: u32,
    mask: u64,
    /// Битов индекса на уровень.
    step: u32,
}

impl Iterator for Walk {
    type Item = (u32, usize);

    #[inline]
    fn next(&mut self) -> Option<(u32, usize)> {
        if self.level > 3 {
            return None;
        }
        let item = (self.level, ((self.va >> self.shift) & self.mask) as usize);
        self.level += 1;
        self.shift = self.shift.wrapping_sub(self.step);
        self.mask = (1u64 << self.step) - 1;
        Some(item)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn geometry_4k_48() {
        let g = Granule::K4;
        assert_eq!((g.levels(48), g.start_level(48), g.entries()), (4, 0, 512));
        assert_eq!(
            [
                g.level_shift(0),
                g.level_shift(1),
                g.level_shift(2),
                g.level_shift(3)
            ],
            [39, 30, 21, 12]
        );
        assert_eq!((g.level_size(1), g.level_size(2)), (1 << 30, 2 << 20));
        assert!(g.block_allowed(1) && g.block_allowed(2) && !g.block_allowed(0));
        assert_eq!(g.levels(39), 3);
    }

    #[test]
    fn geometry_16k_47() {
        let g = Granule::K16;
        assert_eq!((g.levels(47), g.start_level(47), g.entries()), (3, 1, 2048));
        assert_eq!(
            [g.level_shift(1), g.level_shift(2), g.level_shift(3)],
            [36, 25, 14]
        );
        assert_eq!(g.level_size(2), 32 << 20);
        assert!(g.block_allowed(2) && !g.block_allowed(1));
        // 48 бит с 16K — 4 уровня, у верхнего всего 2 записи.
        assert_eq!((g.levels(48), g.start_level(48)), (4, 0));
        assert_eq!(g.index(0xffff_8000_0000_0000, 0, 48), 1);
    }

    #[test]
    fn walk_indices_match_per_level_index() {
        let mut seed = 0x5851_f42d_4c95_7f2du64;
        let mut rand = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for (g, bits) in [(Granule::K4, 36..=48), (Granule::K16, 36..=48)] {
            for va_bits in bits {
                for _ in 0..500 {
                    let va = rand();
                    let want: Vec<(u32, usize)> = (g.start_level(va_bits)..=3)
                        .map(|level| (level, g.index(va, level, va_bits)))
                        .collect();
                    let got: Vec<(u32, usize)> = g.walk(va, va_bits).collect();
                    assert_eq!(got, want, "{g:?} {va_bits} {va:#x}");
                }
            }
        }
    }

    #[test]
    fn index_of_kernel_addresses() {
        let g = Granule::K16;
        let va = 0xffff_c000_0040_4000u64;
        assert_eq!(g.index(va, 1, 47), 0x400); // бит 46 = 1 → верхняя половина таблицы
        assert_eq!(g.index(va, 2, 47), 0);
        assert_eq!(g.index(va, 3, 47), 0x101);
        let g = Granule::K4;
        assert_eq!(g.index(va, 0, 48), 0x180);
        assert_eq!(g.index(va, 3, 48), 0x4);
    }
}
