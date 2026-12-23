// SPDX-License-Identifier: Apache-2.0
//! Дескрипторы VMSAv8-64 (64-битный формат, без LPA2) и атрибуты отображений.

use crate::granule::Granule;

pub const VALID: u64 = 1 << 0;
/// На уровнях 0–2 — признак таблицы, на уровне 3 — признак страницы.
pub const TABLE_OR_PAGE: u64 = 1 << 1;
pub const AP_EL0: u64 = 1 << 6;
pub const AP_RO: u64 = 1 << 7;
pub const SH_INNER: u64 = 0b11 << 8;
pub const AF: u64 = 1 << 10;
pub const NG: u64 = 1 << 11;
pub const PXN: u64 = 1 << 53;
pub const UXN: u64 = 1 << 54;
/// Выходной адрес, биты `[47:12]`.
pub const OA_MASK: u64 = 0x0000_ffff_ffff_f000;

/// Тип памяти; значение — индекс в MAIR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MemType {
    DeviceStrict = 0,
    Device = 1,
    NormalNc = 2,
    Normal = 3,
    NormalTagged = 4,
}

impl MemType {
    const fn from_index(i: u64) -> MemType {
        match i {
            0 => MemType::DeviceStrict,
            1 => MemType::Device,
            2 => MemType::NormalNc,
            4 => MemType::NormalTagged,
            _ => MemType::Normal,
        }
    }

    const fn is_device(self) -> bool {
        matches!(self, MemType::Device | MemType::DeviceStrict)
    }
}

/// MAIR: Device-nGnRnE, Device-nGnRE, Normal NC, Normal WB RA/WA, Normal Tagged (раздел 5.4, S5).
pub const MAIR: u64 = (0x04 << 8) | (0x44 << 16) | (0xff << 24) | (0xf0 << 32);

/// Атрибуты отображения. Ядерное (`user = false`): EL0 доступа не имеет, для EL0
/// не исполняется. Пользовательское: EL0 доступно, привязано к ASID (nG), ядром не
/// исполняется никогда (PXN).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attrs {
    pub mem: MemType,
    pub write: bool,
    pub exec: bool,
    pub user: bool,
}

impl Attrs {
    pub const TEXT: Attrs = Attrs {
        mem: MemType::Normal,
        write: false,
        exec: true,
        user: false,
    };
    pub const RODATA: Attrs = Attrs {
        mem: MemType::Normal,
        write: false,
        exec: false,
        user: false,
    };
    pub const DATA: Attrs = Attrs {
        mem: MemType::Normal,
        write: true,
        exec: false,
        user: false,
    };
    pub const DEVICE: Attrs = Attrs {
        mem: MemType::Device,
        write: true,
        exec: false,
        user: false,
    };
    pub const USER_TEXT: Attrs = Attrs {
        user: true,
        ..Attrs::TEXT
    };
    pub const USER_RODATA: Attrs = Attrs {
        user: true,
        ..Attrs::RODATA
    };
    pub const USER_DATA: Attrs = Attrs {
        user: true,
        ..Attrs::DATA
    };

    pub const fn name(self) -> &'static str {
        match (self.mem.is_device(), self.write, self.exec, self.user) {
            (true, ..) => "dev",
            (false, false, true, false) => "RX",
            (false, false, false, false) => "R",
            (false, true, false, false) => "RW",
            (false, true, true, false) => "RWX",
            (false, false, true, true) => "uRX",
            (false, false, false, true) => "uR",
            (false, true, false, true) => "uRW",
            (false, true, true, true) => "uRWX",
        }
    }
}

/// Конечная запись: блок (уровни 1–2) или страница (уровень 3).
pub const fn leaf(pa: u64, attrs: Attrs, page: bool) -> u64 {
    let mut d = (pa & OA_MASK) | VALID | AF | ((attrs.mem as u64) << 2);
    if page {
        d |= TABLE_OR_PAGE;
    }
    if !attrs.mem.is_device() {
        d |= SH_INNER;
    }
    if !attrs.write {
        d |= AP_RO;
    }
    if attrs.user {
        d |= AP_EL0 | NG | PXN;
        if !attrs.exec {
            d |= UXN;
        }
    } else {
        d |= UXN;
        if !attrs.exec {
            d |= PXN;
        }
    }
    d
}

/// Запись-таблица.
pub const fn table(pa: u64) -> u64 {
    (pa & OA_MASK) | VALID | TABLE_OR_PAGE
}

pub const fn is_valid(d: u64) -> bool {
    d & VALID != 0
}

pub const fn is_table(d: u64, level: u32) -> bool {
    level < 3 && d & 0b11 == 0b11
}

/// Выходной адрес записи (для блоков младшие биты и так нулевые).
pub const fn output_address(d: u64, granule: Granule) -> u64 {
    d & OA_MASK & !(granule.size() - 1)
}

/// Атрибуты конечной записи.
pub const fn attrs_of(d: u64) -> Attrs {
    let user = d & AP_EL0 != 0;
    Attrs {
        mem: MemType::from_index((d >> 2) & 0b111),
        write: d & AP_RO == 0,
        exec: if user { d & UXN == 0 } else { d & PXN == 0 },
        user,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mair_layout() {
        for (i, v) in [0x00u64, 0x04, 0x44, 0xff, 0xf0].iter().enumerate() {
            assert_eq!((MAIR >> (8 * i)) & 0xff, *v);
        }
    }

    #[test]
    fn leaf_bits() {
        let text = leaf(0x4020_0000, Attrs::TEXT, true);
        assert_eq!(text & 0b11, 0b11);
        assert_ne!(text & AP_RO, 0);
        assert_eq!(text & PXN, 0);
        assert_ne!(text & UXN, 0);
        assert_eq!(text & SH_INNER, SH_INNER);
        assert_eq!(output_address(text, Granule::K16), 0x4020_0000);
        assert_eq!(attrs_of(text), Attrs::TEXT);

        let block = leaf(0x4000_0000, Attrs::DATA, false);
        assert_eq!(block & 0b11, 0b01);
        assert_eq!(attrs_of(block), Attrs::DATA);

        let dev = leaf(0x0900_0000, Attrs::DEVICE, true);
        assert_eq!(dev & SH_INNER, 0);
        assert_eq!((dev >> 2) & 0b111, 1);
        assert_eq!(Attrs::DEVICE.name(), "dev");

        let utext = leaf(0x5000_0000, Attrs::USER_TEXT, true);
        assert_ne!(utext & AP_EL0, 0, "EL0 доступно");
        assert_ne!(utext & NG, 0, "привязано к ASID");
        assert_ne!(utext & PXN, 0, "ядро не исполняет код пользователя");
        assert_eq!(utext & UXN, 0);
        assert_eq!(attrs_of(utext), Attrs::USER_TEXT);
        let udata = leaf(0x5000_0000, Attrs::USER_DATA, true);
        assert_ne!(udata & UXN, 0);
        assert_eq!(attrs_of(udata), Attrs::USER_DATA);
        assert_eq!(Attrs::USER_DATA.name(), "uRW");
        assert!(is_table(table(0x1000), 1) && !is_table(table(0x1000), 3));
    }
}
