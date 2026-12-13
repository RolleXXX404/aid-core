// SPDX-License-Identifier: Apache-2.0
//! Функции архитектуры (FEAT_*) и их обнаружение по ID-регистрам.
//!
//! Таблица соответствует разделу 2.3 AID-Kernel-Design.md: функция берётся из
//! ID-регистра, а не выводится из номера версии архитектуры.

use crate::idregs::{IdRegs, Reg};

/// Правило обнаружения по 4-битному полю.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// Беззнаковое поле `>= n`.
    AtLeast(u8),
    /// Знаковое поле `>= n` (0b1111 = −1 = «не реализовано»).
    Signed(i8),
}

/// Описание функции: где искать и с какой версии она появилась.
#[derive(Clone, Copy, Debug)]
pub struct FeatureDesc {
    pub feature: Feature,
    /// Короткое имя без префикса `FEAT_`.
    pub name: &'static str,
    /// Версия архитектуры, где функция появилась («v8.0» — базовая/опциональная).
    pub since: &'static str,
    pub reg: Reg,
    pub shift: u8,
    pub rule: Rule,
}

impl FeatureDesc {
    pub const fn present(&self, regs: &IdRegs) -> bool {
        match self.rule {
            Rule::AtLeast(n) => regs.field(self.reg, self.shift) >= n,
            Rule::Signed(n) => regs.signed_field(self.reg, self.shift) >= n,
        }
    }
}

macro_rules! features {
    ($($v:ident => $name:literal, $since:literal, $reg:ident[$shift:literal], $rule:expr;)*) => {
        /// Функция архитектуры. Порядок вариантов совпадает с [`FEATURES`].
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(u8)]
        pub enum Feature { $($v),* }

        /// Таблица обнаружения функций.
        pub const FEATURES: &[FeatureDesc] = &[
            $(FeatureDesc {
                feature: Feature::$v,
                name: $name,
                since: $since,
                reg: Reg::$reg,
                shift: $shift,
                rule: $rule,
            }),*
        ];
    };
}

use Rule::{AtLeast, Signed};

features! {
    // ID_AA64PFR0_EL1
    El2       => "EL2",        "v8.0", Pfr0[8],   AtLeast(1);
    El3       => "EL3",        "v8.0", Pfr0[12],  AtLeast(1);
    Aarch32El0 => "AArch32-EL0", "v8.0", Pfr0[0], AtLeast(2);
    Fp        => "FP",         "v8.0", Pfr0[16],  Signed(0);
    AdvSimd   => "AdvSIMD",    "v8.0", Pfr0[20],  Signed(0);
    GicSysreg => "GICv3-SYSREG", "v8.0", Pfr0[24], AtLeast(1);
    Ras       => "RAS",        "v8.2", Pfr0[28],  AtLeast(1);
    Sve       => "SVE",        "v8.2", Pfr0[32],  AtLeast(1);
    SecEl2    => "SEL2",       "v8.4", Pfr0[36],  AtLeast(1);
    Mpam      => "MPAM",       "v8.4", Pfr0[40],  AtLeast(1);
    Amu       => "AMUv1",      "v8.4", Pfr0[44],  AtLeast(1);
    Dit       => "DIT",        "v8.4", Pfr0[48],  AtLeast(1);
    Rme       => "RME",        "v9.2", Pfr0[52],  AtLeast(1);
    Csv2      => "CSV2",       "v8.5", Pfr0[56],  AtLeast(1);
    Csv3      => "CSV3",       "v8.5", Pfr0[60],  AtLeast(1);
    // ID_AA64PFR1_EL1
    Bti       => "BTI",        "v8.5", Pfr1[0],   AtLeast(1);
    Ssbs      => "SSBS",       "v8.0", Pfr1[4],   AtLeast(1);
    Mte       => "MTE",        "v8.5", Pfr1[8],   AtLeast(1);
    Mte2      => "MTE2",       "v8.5", Pfr1[8],   AtLeast(2);
    Mte3      => "MTE3",       "v8.7", Pfr1[8],   AtLeast(3);
    Sme       => "SME",        "v9.2", Pfr1[24],  AtLeast(1);
    Nmi       => "NMI",        "v8.8", Pfr1[36],  AtLeast(1);
    Gcs       => "GCS",        "v9.4", Pfr1[44],  AtLeast(1);
    The       => "THE",        "v9.4", Pfr1[48],  AtLeast(1);
    // ID_AA64ISAR0_EL1
    Aes       => "AES",        "v8.0", Isar0[4],  AtLeast(1);
    Sha2      => "SHA256",     "v8.0", Isar0[12], AtLeast(1);
    Crc32     => "CRC32",      "v8.1", Isar0[16], AtLeast(1);
    Lse       => "LSE",        "v8.1", Isar0[20], AtLeast(2);
    Rdm       => "RDM",        "v8.1", Isar0[28], AtLeast(1);
    DotProd   => "DotProd",    "v8.2", Isar0[44], AtLeast(1);
    FlagM     => "FlagM",      "v8.4", Isar0[52], AtLeast(1);
    TlbiOs    => "TLBIOS",     "v8.4", Isar0[56], AtLeast(1);
    TlbiRange => "TLBIRANGE",  "v8.4", Isar0[56], AtLeast(2);
    Rng       => "RNG",        "v8.5", Isar0[60], AtLeast(1);
    // ID_AA64ISAR1_EL1
    Dpb       => "DPB",        "v8.2", Isar1[0],  AtLeast(1);
    Dpb2      => "DPB2",       "v8.5", Isar1[0],  AtLeast(2);
    PauthQarma5 => "PAuth-QARMA5", "v8.3", Isar1[4], AtLeast(1);
    PauthImpdef => "PAuth-IMPDEF", "v8.3", Isar1[8], AtLeast(1);
    Rcpc      => "LRCPC",      "v8.3", Isar1[20], AtLeast(1);
    Rcpc2     => "LRCPC2",     "v8.4", Isar1[20], AtLeast(2);
    Sb        => "SB",         "v8.5", Isar1[36], AtLeast(1);
    SpecRes   => "SPECRES",    "v8.5", Isar1[40], AtLeast(1);
    Bf16      => "BF16",       "v8.6", Isar1[44], AtLeast(1);
    I8mm      => "I8MM",       "v8.6", Isar1[52], AtLeast(1);
    Ls64      => "LS64",       "v8.7", Isar1[60], AtLeast(1);
    // ID_AA64ISAR2_EL1
    WfxT      => "WFxT",       "v8.7", Isar2[0],  AtLeast(2);
    PauthQarma3 => "PAuth-QARMA3", "v8.3", Isar2[12], AtLeast(1);
    Mops      => "MOPS",       "v8.8", Isar2[16], AtLeast(1);
    Hbc       => "HBC",        "v8.8", Isar2[20], AtLeast(1);
    ClrBhb    => "CLRBHB",     "v8.9", Isar2[28], AtLeast(1);
    // ID_AA64MMFR0_EL1
    Asid16    => "ASID16",     "v8.0", Mmfr0[4],  AtLeast(2);
    Gran4K    => "TGRAN4",     "v8.0", Mmfr0[28], Signed(0);
    Gran16K   => "TGRAN16",    "v8.0", Mmfr0[20], AtLeast(1);
    Gran64K   => "TGRAN64",    "v8.0", Mmfr0[24], Signed(0);
    Fgt       => "FGT",        "v8.6", Mmfr0[56], AtLeast(1);
    Ecv       => "ECV",        "v8.6", Mmfr0[60], AtLeast(1);
    // ID_AA64MMFR1_EL1
    Haf       => "HAF",        "v8.1", Mmfr1[0],  AtLeast(1);
    Hafdbs    => "HAFDBS",     "v8.1", Mmfr1[0],  AtLeast(2);
    Vmid16    => "VMID16",     "v8.1", Mmfr1[4],  AtLeast(2);
    Vhe       => "VHE",        "v8.1", Mmfr1[8],  AtLeast(1);
    Pan       => "PAN",        "v8.1", Mmfr1[20], AtLeast(1);
    Pan2      => "PAN2",       "v8.2", Mmfr1[20], AtLeast(2);
    Pan3      => "PAN3",       "v8.7", Mmfr1[20], AtLeast(3);
    Hcx       => "HCX",        "v8.7", Mmfr1[40], AtLeast(1);
    // ID_AA64MMFR2_EL1
    Cnp       => "TTCNP",      "v8.2", Mmfr2[0],  AtLeast(1);
    Iesb      => "IESB",       "v8.2", Mmfr2[12], AtLeast(1);
    Lva       => "LVA",        "v8.2", Mmfr2[16], AtLeast(1);
    Ccidx     => "CCIDX",      "v8.3", Mmfr2[20], AtLeast(1);
    Nv        => "NV",         "v8.3", Mmfr2[24], AtLeast(1);
    Lse2      => "LSE2",       "v8.4", Mmfr2[32], AtLeast(1);
    Ttl       => "TTL",        "v8.4", Mmfr2[48], AtLeast(1);
    Bbm       => "BBM",        "v8.4", Mmfr2[52], AtLeast(1);
    E0pd      => "E0PD",       "v8.5", Mmfr2[60], AtLeast(1);
    // ID_AA64MMFR3_EL1
    S1Pie     => "S1PIE",      "v8.9", Mmfr3[8],  AtLeast(1);
    S1Poe     => "S1POE",      "v8.9", Mmfr3[16], AtLeast(1);
    D128      => "D128",       "v9.4", Mmfr3[32], AtLeast(1);
    // ID_AA64DFR0_EL1
    Pmuv3     => "PMUv3",      "v8.0", Dfr0[8],   Signed(1);
    Spe       => "SPE",        "v8.2", Dfr0[32],  AtLeast(1);
    Trbe      => "TRBE",       "v9.0", Dfr0[44],  AtLeast(1);
    Brbe      => "BRBE",       "v9.2", Dfr0[52],  AtLeast(1);
    // ID_AA64ZFR0_EL1 / ID_AA64SMFR0_EL1
    Sve2      => "SVE2",       "v9.0", Zfr0[0],   AtLeast(1);
    Sme2      => "SME2",       "v9.2", Smfr0[56], AtLeast(1);
}

impl Feature {
    pub fn desc(self) -> &'static FeatureDesc {
        &FEATURES[self as usize]
    }

    pub fn name(self) -> &'static str {
        self.desc().name
    }
}

/// Множество функций (битовая маска; функций меньше 128).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeatureSet(u128);

impl FeatureSet {
    pub const EMPTY: FeatureSet = FeatureSet(0);

    /// Функции одного ЦП-ядра.
    pub fn detect(regs: &IdRegs) -> Self {
        let mut set = Self::EMPTY;
        for desc in FEATURES {
            if desc.present(regs) {
                set.insert(desc.feature);
            }
        }
        set
    }

    pub const fn contains(self, f: Feature) -> bool {
        self.0 & (1u128 << f as u8) != 0
    }

    pub fn insert(&mut self, f: Feature) {
        self.0 |= 1u128 << f as u8;
    }

    pub const fn intersect(self, other: Self) -> Self {
        FeatureSet(self.0 & other.0)
    }

    pub fn contains_all(self, fs: &[Feature]) -> bool {
        fs.iter().all(|f| self.contains(*f))
    }

    /// Функции из `fs`, которых нет в множестве.
    pub fn missing<'a>(self, fs: &'a [Feature]) -> impl Iterator<Item = Feature> + 'a {
        fs.iter().copied().filter(move |f| !self.contains(*f))
    }

    pub fn iter(self) -> impl Iterator<Item = Feature> {
        FEATURES
            .iter()
            .map(|d| d.feature)
            .filter(move |f| self.contains(*f))
    }

    pub const fn len(self) -> u32 {
        self.0.count_ones()
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::samples;

    #[test]
    fn table_order_matches_enum() {
        assert!(FEATURES.len() <= 128);
        for (i, d) in FEATURES.iter().enumerate() {
            assert_eq!(d.feature as usize, i, "{} не на своём месте", d.name);
        }
    }

    #[test]
    fn cortex_a53_is_plain_v8_0() {
        let set = FeatureSet::detect(&samples::cortex_a53());
        for f in [
            Feature::El2,
            Feature::El3,
            Feature::Fp,
            Feature::AdvSimd,
            Feature::Crc32,
            Feature::Aes,
            Feature::Gran4K,
            Feature::Gran64K,
            Feature::Asid16,
            Feature::Pmuv3,
        ] {
            assert!(set.contains(f), "нет {}", f.name());
        }
        for f in [
            Feature::Lse,
            Feature::Vhe,
            Feature::Pan,
            Feature::Gran16K,
            Feature::Rcpc,
        ] {
            assert!(!set.contains(f), "лишняя {}", f.name());
        }
    }

    #[test]
    fn cortex_a76_is_v8_2() {
        let set = FeatureSet::detect(&samples::cortex_a76());
        for f in [
            Feature::Lse,
            Feature::Rcpc,
            Feature::Vhe,
            Feature::Pan2,
            Feature::Gran16K,
            Feature::Hafdbs,
            Feature::Vmid16,
            Feature::DotProd,
            Feature::Ras,
            Feature::Csv2,
            Feature::Csv3,
            Feature::Dpb,
            Feature::Cnp,
            Feature::Iesb,
        ] {
            assert!(set.contains(f), "нет {}", f.name());
        }
        assert!(!set.contains(Feature::Rcpc2));
        assert!(!set.contains(Feature::Bti));
    }

    #[test]
    fn missing_lists_absent() {
        let set = FeatureSet::detect(&samples::cortex_a53());
        let missing: Vec<_> = set.missing(&[Feature::Lse, Feature::Crc32]).collect();
        assert_eq!(missing, [Feature::Lse]);
    }
}
