// SPDX-License-Identifier: Apache-2.0
//! Снимок ID-регистров одного ЦП-ядра и доступ к их полям.

/// ID-регистры ЦП-ядра, снятые при загрузке (этап S1, раздел 5.4).
///
/// Раскладка `#[repr(C)]` — контракт с `boot.S`: ассемблер получает смещения
/// полей через `offset_of!`, поэтому поля можно переставлять без правки asm.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdRegs {
    pub midr: u64,
    pub mpidr: u64,
    pub revidr: u64,
    pub pfr0: u64,
    pub pfr1: u64,
    pub dfr0: u64,
    pub isar0: u64,
    pub isar1: u64,
    pub isar2: u64,
    pub mmfr0: u64,
    pub mmfr1: u64,
    pub mmfr2: u64,
    pub mmfr3: u64,
    pub zfr0: u64,
    pub smfr0: u64,
    pub ctr: u64,
    pub clidr: u64,
    pub dczid: u64,
    /// CCSIDR, снятые через CSSELR: `[L1 D/U, L1 I, L2 D/U, L3 D/U]`.
    pub ccsidr: [u64; 4],
}

/// ID-регистр, в котором лежит поле функции.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reg {
    Pfr0,
    Pfr1,
    Dfr0,
    Isar0,
    Isar1,
    Isar2,
    Mmfr0,
    Mmfr1,
    Mmfr2,
    Mmfr3,
    Zfr0,
    Smfr0,
}

impl Reg {
    /// Архитектурное имя регистра.
    pub const fn name(self) -> &'static str {
        match self {
            Reg::Pfr0 => "ID_AA64PFR0_EL1",
            Reg::Pfr1 => "ID_AA64PFR1_EL1",
            Reg::Dfr0 => "ID_AA64DFR0_EL1",
            Reg::Isar0 => "ID_AA64ISAR0_EL1",
            Reg::Isar1 => "ID_AA64ISAR1_EL1",
            Reg::Isar2 => "ID_AA64ISAR2_EL1",
            Reg::Mmfr0 => "ID_AA64MMFR0_EL1",
            Reg::Mmfr1 => "ID_AA64MMFR1_EL1",
            Reg::Mmfr2 => "ID_AA64MMFR2_EL1",
            Reg::Mmfr3 => "ID_AA64MMFR3_EL1",
            Reg::Zfr0 => "ID_AA64ZFR0_EL1",
            Reg::Smfr0 => "ID_AA64SMFR0_EL1",
        }
    }
}

impl IdRegs {
    /// Нулевой снимок (для статических таблиц ядра).
    pub const ZERO: IdRegs = IdRegs {
        midr: 0,
        mpidr: 0,
        revidr: 0,
        pfr0: 0,
        pfr1: 0,
        dfr0: 0,
        isar0: 0,
        isar1: 0,
        isar2: 0,
        mmfr0: 0,
        mmfr1: 0,
        mmfr2: 0,
        mmfr3: 0,
        zfr0: 0,
        smfr0: 0,
        ctr: 0,
        clidr: 0,
        dczid: 0,
        ccsidr: [0; 4],
    };

    /// Значение регистра.
    pub const fn get(&self, reg: Reg) -> u64 {
        match reg {
            Reg::Pfr0 => self.pfr0,
            Reg::Pfr1 => self.pfr1,
            Reg::Dfr0 => self.dfr0,
            Reg::Isar0 => self.isar0,
            Reg::Isar1 => self.isar1,
            Reg::Isar2 => self.isar2,
            Reg::Mmfr0 => self.mmfr0,
            Reg::Mmfr1 => self.mmfr1,
            Reg::Mmfr2 => self.mmfr2,
            Reg::Mmfr3 => self.mmfr3,
            Reg::Zfr0 => self.zfr0,
            Reg::Smfr0 => self.smfr0,
        }
    }

    /// Беззнаковое 4-битное поле.
    pub const fn field(&self, reg: Reg, shift: u8) -> u8 {
        ((self.get(reg) >> shift) & 0xf) as u8
    }

    /// Знаковое 4-битное поле: у FP, AdvSIMD, TGran4, TGran64 значение
    /// 0b1111 (−1) означает «не реализовано».
    pub const fn signed_field(&self, reg: Reg, shift: u8) -> i8 {
        let v = self.field(reg, shift);
        if v & 0x8 != 0 { v as i8 - 16 } else { v as i8 }
    }

    /// Минимальная строка D-кэша в байтах (CTR_EL0.DminLine).
    pub const fn dcache_line(&self) -> u32 {
        4 << ((self.ctr >> 16) & 0xf)
    }

    /// Минимальная строка I-кэша в байтах (CTR_EL0.IminLine).
    pub const fn icache_line(&self) -> u32 {
        4 << (self.ctr & 0xf)
    }

    /// Размер блока `DC ZVA` в байтах; `None`, если инструкция запрещена.
    pub const fn dc_zva_block(&self) -> Option<u32> {
        zva_block(self.dczid)
    }

    /// Разрядность физического адреса по ID_AA64MMFR0_EL1.PARange.
    pub const fn pa_bits(&self) -> u8 {
        match self.mmfr0 & 0xf {
            0 => 32,
            1 => 36,
            2 => 40,
            3 => 42,
            4 => 44,
            5 => 48,
            6 => 52,
            7 => 56,
            _ => 0,
        }
    }
}

/// DCZID_EL0.BS — логарифм количества 32-битных слов, максимум 2 КиБ.
/// DZP запрещает операцию независимо от размера блока.
const fn zva_block(dczid: u64) -> Option<u32> {
    let bs = dczid & 0xf;
    if dczid & 0x10 != 0 || bs > 9 { None } else { Some(4 << bs) }
}

/// DC ZVA обнуляет весь содержащий адрес блок. Обе границы должны
/// совпадать с границами блоков. Для мелких блоков дешевле пары STP.
pub fn zva_stride(dczid: u64, base: usize, len: usize) -> Option<usize> {
    let bytes = zva_block(dczid)? as usize;
    (bytes >= 32 && len != 0 && (base | len) & (bytes - 1) == 0 && base.checked_add(len).is_some())
        .then_some(bytes)
}

/// Значение MPIDR_EL1: аппаратный аффинитет ЦП-ядра.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Mpidr(pub u64);

impl Mpidr {
    /// Маска полей Aff3:Aff2:Aff1:Aff0 — именно так ЦП-ядро адресуют PSCI и GIC.
    pub const AFF_MASK: u64 = 0xff_00ff_ffff;

    pub const fn affinity(self) -> u64 {
        self.0 & Self::AFF_MASK
    }

    /// Поле AffN (0..=3).
    pub const fn aff(self, n: u8) -> u8 {
        match n {
            0 => self.0 as u8,
            1 => (self.0 >> 8) as u8,
            2 => (self.0 >> 16) as u8,
            _ => (self.0 >> 32) as u8,
        }
    }

    /// Признак MT: Aff0 нумерует аппаратные потоки (SMT).
    pub const fn mt(self) -> bool {
        self.0 & (1 << 24) != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::samples;

    #[test]
    fn fields_and_signed_fields() {
        let a53 = samples::cortex_a53();
        assert_eq!(a53.field(Reg::Isar0, 16), 1, "CRC32");
        assert_eq!(a53.signed_field(Reg::Pfr0, 16), 0, "FP есть");
        let no_fp = IdRegs {
            pfr0: 0xf << 16,
            ..IdRegs::default()
        };
        assert_eq!(no_fp.signed_field(Reg::Pfr0, 16), -1);
    }

    #[test]
    fn cache_lines_and_pa() {
        let a76 = samples::cortex_a76();
        assert_eq!(a76.dcache_line(), 64);
        assert_eq!(a76.icache_line(), 64);
        assert_eq!(a76.dc_zva_block(), Some(64));
        assert_eq!(a76.pa_bits(), 40);
    }

    #[test]
    fn zva_requires_complete_blocks_on_the_local_cpu() {
        for bs in 0..=15 {
            for len in [4096, 16384] {
                let base = 0x4000;
                let expected = (3..=9).contains(&bs).then_some(4usize << bs);
                assert_eq!(zva_stride(bs, base, len), expected);
                assert_eq!(zva_stride(bs | 0x10, base, len), None);
                assert_eq!(zva_stride(bs, base, 0), None);
                assert_eq!(zva_stride(bs, base, len - 1), None);
                assert_eq!(zva_stride(bs, base + 1, len), None);
                assert_eq!(zva_stride(bs, usize::MAX - len + 1, len), None);
                if let Some(step) = expected {
                    for off in 1..step {
                        assert_eq!(zva_stride(bs, base + off, len - off), None);
                        assert_eq!(zva_stride(bs, base, len + off), None);
                    }
                }
            }
        }
    }

    #[test]
    fn mpidr_affinity() {
        let m = Mpidr(0x8000_0000 | (1 << 24) | 0x01_0203);
        assert_eq!(m.affinity(), 0x01_0203);
        assert_eq!((m.aff(2), m.aff(1), m.aff(0)), (1, 2, 3));
        assert!(m.mt());
    }
}
