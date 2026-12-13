// SPDX-License-Identifier: Apache-2.0
//! Уровни ISA образа ядра (раздел 2.2) и режимы привилегий (раздел 3.4).

use crate::features::{Feature, FeatureSet};

/// Уровень ISA: набор функций, меняющих кодогенерацию ядра.
///
/// Ядро собрано под `softfloat`, поэтому SIMD/FP-функции (DotProd, FP16)
/// на уровень не влияют — они важны только пространству пользователя.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum IsaLevel {
    A0,
    A1,
    A2,
    A3,
}

impl IsaLevel {
    pub const ALL: [IsaLevel; 4] = [IsaLevel::A0, IsaLevel::A1, IsaLevel::A2, IsaLevel::A3];

    pub const fn name(self) -> &'static str {
        match self {
            IsaLevel::A0 => "A0",
            IsaLevel::A1 => "A1",
            IsaLevel::A2 => "A2",
            IsaLevel::A3 => "A3",
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            IsaLevel::A0 => "Baseline, ARMv8.0",
            IsaLevel::A1 => "Modern, ARMv8.2+",
            IsaLevel::A2 => "Secure, ARMv9.0",
            IsaLevel::A3 => "Horizon, ARMv8.8/9.3+",
        }
    }

    /// Функции, без которых код уровня исполнять нельзя.
    pub const fn required(self) -> &'static [Feature] {
        use Feature::*;
        match self {
            IsaLevel::A0 => &[],
            IsaLevel::A1 => &[Lse, Rcpc, Crc32],
            IsaLevel::A2 => &[Lse, Rcpc, Crc32, Lse2, Rcpc2, FlagM, Sb],
            IsaLevel::A3 => &[Lse, Rcpc, Crc32, Lse2, Rcpc2, FlagM, Sb, Mops, Hbc],
        }
    }

    /// Флаги `-C target-feature` для сборки уровня — только стабильные в rustc.
    ///
    /// `lse2`, `mops` и `hbc` в стабильном rustc пока нестабильны, поэтому LSE2
    /// (важна лишь для 128-битных атомиков) и MOPS/HBC остаются требованиями
    /// уровня при загрузке, но в кодогенерацию не идут: образ A3 пока совпадает
    /// с A2 по коду. CPY*/SET* вместо memcpy появятся со стабилизацией `mops`.
    pub const fn target_features(self) -> &'static str {
        match self {
            IsaLevel::A0 => "",
            IsaLevel::A1 => "+lse,+rcpc,+crc",
            IsaLevel::A2 | IsaLevel::A3 => "+lse,+rcpc,+crc,+rcpc2,+flagm,+sb",
        }
    }

    /// Обходы эррат при сборке (`-C …`, 4.6): код уровня A0 исполняется и на Cortex-A53, а
    /// там #835769 (умножение с накоплением после обращения к памяти — компилятор вставляет
    /// NOP) и #843419 (ADRP в последних словах страницы — компоновщик правит код). Выше A0
    /// ЦП-ядер A53 нет (ARMv8.0). Обход #835769 в LLVM — функция цели, которой нет в списке
    /// rustc: она передаётся в LLVM как есть, с предупреждением (его гасит `KNOWN_WARNING`).
    pub const fn errata_codegen(self) -> &'static [&'static str] {
        match self {
            IsaLevel::A0 => &[
                "target-feature=+fix-cortex-a53-835769",
                "link-arg=--fix-cortex-a53-843419",
            ],
            _ => &[],
        }
    }

    /// Ожидаемое предупреждение rustc о функции-обходе из `errata_codegen`.
    pub const KNOWN_WARNING: &'static str = "`fix-cortex-a53-835769`";

    /// Максимальный уровень, который поддерживают все ЦП-ядра.
    pub fn best(system: FeatureSet) -> Self {
        let mut best = IsaLevel::A0;
        for level in Self::ALL {
            if system.contains_all(level.required()) {
                best = level;
            }
        }
        best
    }

    /// `a0`…`a3` без учёта регистра.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|l| l.name().eq_ignore_ascii_case(s))
    }
}

/// Режим привилегий ядра (раздел 3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootMode {
    /// H: ядро в EL2 с VHE (`HCR_EL2.E2H = TGE = 1`).
    Vhe,
    /// K: ядро в EL1, в EL2 — заглушка AID-hyp.
    Classic,
    /// E: прошивка отдала EL1, виртуализация недоступна.
    El1Only,
}

impl BootMode {
    /// Выбор режима по EL входа и функциям, общим для всех ЦП-ядер.
    pub fn choose(entry_el: u8, system: FeatureSet) -> Option<Self> {
        match entry_el {
            2 if system.contains(Feature::Vhe) => Some(BootMode::Vhe),
            2 => Some(BootMode::Classic),
            1 => Some(BootMode::El1Only),
            _ => None,
        }
    }

    pub const fn letter(self) -> char {
        match self {
            BootMode::Vhe => 'H',
            BootMode::Classic => 'K',
            BootMode::El1Only => 'E',
        }
    }

    /// EL, в котором работает ядро.
    pub const fn kernel_el(self) -> u8 {
        match self {
            BootMode::Vhe => 2,
            BootMode::Classic | BootMode::El1Only => 1,
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            BootMode::Vhe => "ядро в EL2 с VHE",
            BootMode::Classic => "ядро в EL1, заглушка в EL2",
            BootMode::El1Only => "ядро в EL1, без EL2",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::samples;

    #[test]
    fn levels_of_known_cores() {
        let a53 = FeatureSet::detect(&samples::cortex_a53());
        let a76 = FeatureSet::detect(&samples::cortex_a76());
        assert_eq!(IsaLevel::best(a53), IsaLevel::A0);
        assert_eq!(IsaLevel::best(a76), IsaLevel::A1);
    }

    #[test]
    fn level_a2_and_a3() {
        let mut r = samples::cortex_a76();
        r.mmfr2 |= 1 << 32; // LSE2
        r.isar1 |= (2 << 20) | (1 << 36); // LRCPC2, SB
        r.isar0 |= 1 << 52; // FlagM
        assert_eq!(IsaLevel::best(FeatureSet::detect(&r)), IsaLevel::A2);
        r.isar2 |= (1 << 16) | (1 << 20); // MOPS, HBC
        assert_eq!(IsaLevel::best(FeatureSet::detect(&r)), IsaLevel::A3);
    }

    #[test]
    fn levels_are_cumulative() {
        for pair in IsaLevel::ALL.windows(2) {
            let (lo, hi) = (pair[0], pair[1]);
            assert!(lo.required().iter().all(|f| hi.required().contains(f)));
        }
    }

    #[test]
    fn parse_and_modes() {
        assert_eq!(IsaLevel::parse("a2"), Some(IsaLevel::A2));
        assert_eq!(IsaLevel::parse("A9"), None);
        let a53 = FeatureSet::detect(&samples::cortex_a53());
        let a76 = FeatureSet::detect(&samples::cortex_a76());
        assert_eq!(BootMode::choose(2, a53), Some(BootMode::Classic));
        assert_eq!(BootMode::choose(2, a76), Some(BootMode::Vhe));
        assert_eq!(BootMode::choose(1, a76), Some(BootMode::El1Only));
        assert_eq!(BootMode::choose(3, a76), None);
    }
}
