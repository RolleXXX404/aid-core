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
