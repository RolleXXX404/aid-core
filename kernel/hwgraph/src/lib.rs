// SPDX-License-Identifier: Apache-2.0
//! Модель оборудования AID (раздел 4 AID-Kernel-Design.md).
//!
//! Крейт чистый: никаких обращений к железу, только расчёты по снимкам
//! регистров и данным прошивки. Поэтому он собирается и тестируется на хосте, а ядро
//! получает те же функции под `aarch64-unknown-none-softfloat`.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod cache;
pub mod calib;
pub mod errata;
pub mod features;
pub mod idregs;
pub mod irqlines;
pub mod level;
pub mod midr;
pub mod mitigations;
pub mod msi;
pub mod opp;
pub mod topology;

pub use cache::{CacheInfo, CacheKind};
pub use errata::{Errata, errata};
pub use features::{Feature, FeatureSet};
pub use idregs::{IdRegs, Mpidr, Reg};
pub use level::{BootMode, IsaLevel};
pub use midr::Midr;

/// Функции, общие для всех ЦП-ядер: пересечение наборов (раздел 2.2).
/// Снимки можно брать по ссылке прямо из таблицы опроса (ADR 119).
pub fn system_features<'a>(cores: impl IntoIterator<Item = &'a IdRegs>) -> FeatureSet {
    let mut iter = cores.into_iter();
    let Some(first) = iter.next() else {
        return FeatureSet::EMPTY;
    };
    iter.fold(FeatureSet::detect(first), |acc, regs| {
        acc.intersect(FeatureSet::detect(regs))
    })
}

/// Классы ЦП-ядер по декларации — модель MIDR и конфигурация L2 (раздел 4.4). Классы по
/// замерам — `calib::measured_classes` (ADR 052); при шумном замере остаются эти. Пишет номер
/// класса каждого ЦП-ядра в `out` и возвращает число классов.
pub fn classify<'a>(cores: impl IntoIterator<Item = &'a IdRegs>, out: &mut [u8]) -> usize {
    let mut keys: [(u32, u64); 16] = [(0, 0); 16];
    let mut count = 0usize;
    for (i, regs) in cores.into_iter().enumerate() {
        let key = (Midr(regs.midr).model(), regs.ccsidr[2]);
        let class = match keys[..count].iter().position(|k| *k == key) {
            Some(c) => c,
            None if count < keys.len() => {
                keys[count] = key;
                count += 1;
                count - 1
            }
            None => keys.len() - 1,
        };
        if let Some(slot) = out.get_mut(i) {
            *slot = class as u8;
        }
    }
    count
}

#[cfg(test)]
pub(crate) mod samples {
    use super::IdRegs;

    /// Cortex-A53 r0p4 (значения модели QEMU): ARMv8.0, без 16K-гранулы.
    pub fn cortex_a53() -> IdRegs {
        IdRegs {
            midr: 0x410f_d034,
            pfr0: 0x0000_2222,
            dfr0: 0x1030_5106,
            isar0: 0x0001_1120,
            mmfr0: 0x0000_1122,
            ctr: 0x8444_c004,
            clidr: 0x0a20_0023,
            dczid: 0x4,
            ccsidr: [0x700f_e01a, 0x201f_e00a, 0x707f_e07a, 0],
            ..IdRegs::default()
        }
    }

    /// Cortex-A76 r4p1 (значения модели QEMU): ARMv8.2 + LSE, RCpc, VHE, 16K.
    pub fn cortex_a76() -> IdRegs {
        IdRegs {
            midr: 0x414f_d0b1,
            pfr0: 0x1100_0000_1011_1112,
            dfr0: 0x0000_0000_1030_5408,
            isar0: 0x0000_1000_1021_1120,
            isar1: 0x0000_0000_0010_0001,
            mmfr0: 0x0000_0000_0010_1122,
            mmfr1: 0x0000_0000_1021_2122,
            mmfr2: 0x0000_0000_0000_1011,
            ctr: 0x8444_c004,
            clidr: 0x8200_0023,
            dczid: 0x4,
            ccsidr: [0x701f_e01a, 0x201f_e01a, 0x707f_e03a, 0],
            ..IdRegs::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_set_is_intersection() {
        let a53 = samples::cortex_a53();
        let a76 = samples::cortex_a76();
        let sys = system_features(&[a76, a53]);
        assert!(sys.contains(Feature::Crc32));
        assert!(!sys.contains(Feature::Lse), "LSE есть только у A76");
        assert!(!sys.contains(Feature::Vhe));
        assert_eq!(IsaLevel::best(sys), IsaLevel::A0);
    }

    #[test]
    fn classify_heterogeneous() {
        let a53 = samples::cortex_a53();
        let a76 = samples::cortex_a76();
        let mut out = [0u8; 4];
        let n = classify(&[a53, a53, a76, a76], &mut out);
        assert_eq!(n, 2);
        assert_eq!(out, [0, 0, 1, 1]);
    }

    #[test]
    fn sparse_probe_keeps_table_order_and_skips_missing_cpus() {
        let a53 = samples::cortex_a53();
        let a76 = samples::cortex_a76();
        let table = [None, Some(a76), None, Some(a53), Some(a76), None];
        let probed = table.iter().flatten();
        assert_eq!(system_features(probed.clone()), system_features(&[a76, a53]));
        let mut out = [u8::MAX; 4];
        assert_eq!(classify(probed, &mut out), 2);
        assert_eq!(out, [0, 1, 0, u8::MAX]);
        let empty = table[..1].iter().flatten();
        assert_eq!(system_features(empty.clone()), FeatureSet::EMPTY);
        assert_eq!(classify(empty, &mut out), 0);
        assert_eq!(out, [0, 1, 0, u8::MAX]);
    }

    #[test]
    fn empty_system() {
        assert_eq!(system_features(&[]), FeatureSet::EMPTY);
    }
}
