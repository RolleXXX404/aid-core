// SPDX-License-Identifier: Apache-2.0
//! Кэши ЦП-ядра по CLIDR_EL1 и CCSIDR_EL1.
//!
//! Arm не гарантирует, что CCSIDR отражает реальную геометрию кэша (поле
//! предназначено для обслуживания по set/way), поэтому это лишь первое
//! приближение: точные размеры дадут PPTT (ACPI) и узлы кэшей в DT.

use crate::features::Feature;
use crate::idregs::IdRegs;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheKind {
    Instruction,
    Data,
    Unified,
}

impl CacheKind {
    pub const fn suffix(self) -> &'static str {
        match self {
            CacheKind::Instruction => "i",
            CacheKind::Data => "d",
            CacheKind::Unified => "",
        }
    }
}

/// Геометрия одного кэша.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheInfo {
    pub level: u8,
    pub kind: CacheKind,
    pub line: u32,
    pub ways: u32,
    pub sets: u32,
}

impl CacheInfo {
    pub const fn size(&self) -> u64 {
        self.line as u64 * self.ways as u64 * self.sets as u64
    }

    /// Разбор CCSIDR_EL1; `ccidx` — 64-битный формат FEAT_CCIDX.
    pub const fn from_ccsidr(level: u8, kind: CacheKind, ccsidr: u64, ccidx: bool) -> Self {
        let line = 1u32 << ((ccsidr & 0x7) + 4);
        let (ways, sets) = if ccidx {
            (
                ((ccsidr >> 3) & 0x1f_ffff) + 1,
                ((ccsidr >> 32) & 0xff_ffff) + 1,
            )
        } else {
            (((ccsidr >> 3) & 0x3ff) + 1, ((ccsidr >> 13) & 0x7fff) + 1)
        };
        CacheInfo {
            level,
            kind,
            line,
            ways: ways as u32,
            sets: sets as u32,
        }
    }
}

/// Тип кэша уровня `level` (1..=7) из CLIDR_EL1.Ctype<n>:
/// 0 — нет, 1 — только I, 2 — только D, 3 — раздельные I и D, 4 — общий.
pub const fn clidr_ctype(clidr: u64, level: u8) -> u8 {
    ((clidr >> (3 * (level as u64 - 1))) & 0x7) as u8
}

/// Кэши L1–L3, для которых при зондировании сняты CCSIDR.
pub fn caches(regs: &IdRegs) -> impl Iterator<Item = CacheInfo> + '_ {
    let ccidx = crate::FeatureSet::detect(regs).contains(Feature::Ccidx);
    let mut out: [Option<CacheInfo>; 4] = [None; 4];
    match clidr_ctype(regs.clidr, 1) {
        1 => {
            out[1] = Some(CacheInfo::from_ccsidr(
                1,
                CacheKind::Instruction,
                regs.ccsidr[1],
                ccidx,
            ))
        }
        2 => {
            out[0] = Some(CacheInfo::from_ccsidr(
                1,
                CacheKind::Data,
                regs.ccsidr[0],
                ccidx,
            ))
        }
        3 => {
            out[0] = Some(CacheInfo::from_ccsidr(
                1,
                CacheKind::Data,
                regs.ccsidr[0],
                ccidx,
            ));
            out[1] = Some(CacheInfo::from_ccsidr(
                1,
                CacheKind::Instruction,
                regs.ccsidr[1],
                ccidx,
            ));
        }
        4 => {
            out[0] = Some(CacheInfo::from_ccsidr(
                1,
                CacheKind::Unified,
                regs.ccsidr[0],
                ccidx,
            ))
        }
        _ => {}
    }
    for (level, slot) in [(2u8, 2usize), (3, 3)] {
        let kind = match clidr_ctype(regs.clidr, level) {
            2 | 3 => CacheKind::Data,
            4 => CacheKind::Unified,
            _ => continue,
        };
        out[slot] = Some(CacheInfo::from_ccsidr(
            level,
            kind,
            regs.ccsidr[slot],
            ccidx,
        ));
    }
    out.into_iter().flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::samples;

    #[test]
    fn cortex_a53_caches() {
        let c: Vec<_> = caches(&samples::cortex_a53()).collect();
        assert_eq!(c.len(), 3);
        assert_eq!(
            (c[0].kind, c[0].size(), c[0].ways, c[0].line),
            (CacheKind::Data, 32 << 10, 4, 64)
        );
        assert_eq!(
            (c[1].kind, c[1].size(), c[1].ways),
            (CacheKind::Instruction, 32 << 10, 2)
        );
        assert_eq!(
            (c[2].level, c[2].kind, c[2].size(), c[2].ways),
            (2, CacheKind::Unified, 1 << 20, 16)
        );
    }

    #[test]
    fn cortex_a76_caches() {
        let c: Vec<_> = caches(&samples::cortex_a76()).collect();
        assert_eq!(c[0].size(), 64 << 10);
        assert_eq!(c[2].size(), 512 << 10);
        assert_eq!(c[2].ways, 8);
    }

    #[test]
    fn ccidx_format() {
        // 64-битный формат: NumSets в [55:32], Associativity в [23:3].
        let raw = (511u64 << 32) | (15 << 3) | 2;
        let c = CacheInfo::from_ccsidr(2, CacheKind::Unified, raw, true);
        assert_eq!((c.sets, c.ways, c.line), (512, 16, 64));
        assert_eq!(c.size(), 512 << 10);
    }
}
