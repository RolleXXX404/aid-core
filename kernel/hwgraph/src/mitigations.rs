// SPDX-License-Identifier: Apache-2.0
//! Профиль митигаций Spectre v2 и Spectre-BHB класса ЦП-ядра (раздел 6.2, AUD3-01). Источник —
//! Arm, «Whitepaper Spectre-BHB: Speculative Target Reuse Attacks», версия 1.8-r0p2
//! (<https://documentation-service.arm.com/static/6582fe1db52744113be61756>), таблица 1 и
//! примечания 1–4: число итераций цикла `K` на входе в старший EL, `FEAT_CLRBHB`
//! (`ID_AA64ISAR2_EL1[31:28]`, `HINT #22`), `FEAT_ECBHB` (`ID_AA64MMFR1_EL1[63:60]`), ядра без
//! `FEAT_CSV2` (`ID_AA64PFR0_EL1[59:56]` = 0) — очистка предсказателя на смене контекста
//! (прошивка: `SMCCC_ARCH_WORKAROUND_1`), Cortex-A73/A75 — только прошивка
//! (`SMCCC_ARCH_WORKAROUND_3`). Чего в таблице нет — модель Arm считается незатронутой (там
//! перечислены все затронутые ядра Arm), чужая модель — неизвестной: решает прошивка.

use crate::Midr;

/// Что нужно ЦП-ядру против Spectre-BHB (по модели и ID-регистрам, без прошивки).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bhb {
    /// Не затронуто: модели нет в таблице Arm или `FEAT_ECBHB`.
    Unaffected,
    /// Цикл из `K` ветвлений на входе из EL0 — или `CLRBHB`, если он есть.
    Loop(u16),
    /// Только прошивка (`SMCCC_ARCH_WORKAROUND_3`): Cortex-A73/A75 — весь предсказатель (примеч. 2);
    /// Cortex-A65/Neoverse E1 — по Arm выключение MMU старшего EL (примеч. 4), у нас — прошивка.
    Firmware,
    /// Модель не Arm (или не из таблицы): затронута ли — не подтверждено; решает прошивка
    /// (`SMCCC_ARCH_FEATURES(WORKAROUND_3)`), а `CLRBHB` при наличии — дёшево и безопасно.
    Unknown,
}

/// Потребность класса ЦП-ядра.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Need {
    /// Spectre v2: нет `FEAT_CSV2` у затронутой модели — очистка предсказателя прошивкой
    /// (`SMCCC_ARCH_WORKAROUND_1`); она же закрывает и BHB (раздел «Cores without FEAT_CSV2»).
    pub v2_firmware: bool,
    pub bhb: Bhb,
    /// `FEAT_CLRBHB`: `HINT #22` очищает историю — вместо цикла.
    pub clrbhb: bool,
}

/// `K` из таблицы 1 для модели Arm (`None` — модели в таблице нет).
pub fn bhb_loop(midr: Midr) -> Option<u16> {
    if midr.implementer() != 0x41 {
        return None;
    }
    Some(match midr.part() {
        0xd07 | 0xd08 => 8,                  // Cortex-A57, Cortex-A72 (обе ревизии, примеч. 1)
        0xd0b..=0xd0e => 24, // Cortex-A76, Neoverse N1, A77, A76AE
        0xd41 | 0xd42 | 0xd4b | 0xd44 | 0xd48 | 0xd47 | 0xd49 | 0xd40 => 32, // A78, A78AE, A78C, X1, X2, A710, N2, V1
        0xd4d | 0xd81 => 38,                 // Cortex-A715, Cortex-A720
        0xd4e | 0xd4f => 132,                // Cortex-X3, Neoverse V2
        _ => return None,
    })
}

/// Потребность ЦП-ядра: MIDR и поля `CSV2`, `ECBHB`, `CLRBHB` его ID-регистров.
pub fn need(midr: Midr, pfr0: u64, mmfr1: u64, isar2: u64) -> Need {
    let csv2 = (pfr0 >> 56) & 0xf;
    let ecbhb = (mmfr1 >> 60) & 0xf == 1;
    let clrbhb = (isar2 >> 28) & 0xf == 1;
    let arm = midr.implementer() == 0x41;
    let part = midr.part();
    // A73/A75: предсказатель целиком — только прошивкой, независимо от CSV2 (примеч. 2).
    let firmware_only = arm && matches!(part, 0xd09 | 0xd0a);
    // A65, A65AE, Neoverse E1 (примеч. 4: выключение MMU старшего EL) — у нас прошивка.
    let mmu_toggle = arm && matches!(part, 0xd06 | 0xd43 | 0xd4a);
    let bhb = if ecbhb {
        Bhb::Unaffected
    } else if firmware_only || mmu_toggle {
        Bhb::Firmware
    } else if let Some(k) = bhb_loop(midr) {
        Bhb::Loop(k)
    } else if arm {
        // Модели Arm, которых нет в таблице (A53, A55, A510, A520, …), Arm затронутыми не
        // называет (A510 — примеч. 3).
        Bhb::Unaffected
    } else {
        Bhb::Unknown
    };
    // Spectre v2 — у затронутых моделей без CSV2: A57, A72 до r1p0, A73/A75 без CSV2.
    let v2_firmware = csv2 == 0 && arm && matches!(part, 0xd07..=0xd0a);
    Need {
        v2_firmware,
        bhb,
        clrbhb,
    }
}

/// SMCCC: `SMCCC_ARCH_WORKAROUND_1` (очистка предсказателя ветвлений, Spectre v2) и
/// `SMCCC_ARCH_WORKAROUND_3` (Spectre-BHB) — DEN0028 (SMC Calling Convention).
pub const WORKAROUND_1: u32 = 0x8000_8000;
pub const WORKAROUND_3: u32 = 0x8000_3fff;

/// Вход из EL0 — вариант таблицы векторов.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    Plain,
    /// Цикл из `K` ветвлений, затем `DSB SY; ISB` (таблица 1).
    Loop(u16),
    /// `CLRBHB` (`HINT #22`) и `ISB`.
    Clrbhb,
    /// Вызов прошивки с этим номером функции.
    Firmware(u32),
}

/// Состояние защиты для журнала (`@aid:mitigations`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Не нужна.
    NotNeeded,
    /// Включена (вариантом `Entry`).
    On,
    /// Нужна, но нечем: прошивка вызова не даёт.
    Unmitigated,
    /// Модель неизвестна, прошивка не объявила нужды — затронута ли, не подтверждено.
    Unconfirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice {
    pub entry: Entry,
    pub v2: State,
    pub bhb: State,
}

/// Выбрать вход по потребности и по тому, что прошивка подтвердила (`SMCCC_ARCH_FEATURES`
/// вернул успех): `wa1`, `wa3`. Без CSV2 очистка предсказателя (`WORKAROUND_1`) закрывает и
/// BHB (раздел «Cores without FEAT_CSV2»); её нет — BHB циклом (примеч. 1), а v2 остаётся
/// незакрытым. `CLRBHB` — вместо цикла («code that knows that CLRBHB has been implemented
/// could omit the loop»).
pub fn choose(n: Need, wa1: bool, wa3: bool) -> Choice {
    let mut v2 = State::NotNeeded;
    if n.v2_firmware {
        if wa1 {
            return Choice {
                entry: Entry::Firmware(WORKAROUND_1),
                v2: State::On,
                bhb: if n.bhb == Bhb::Unaffected { State::NotNeeded } else { State::On },
            };
        }
        v2 = State::Unmitigated;
    }
    let (entry, bhb) = match n.bhb {
        Bhb::Unaffected => (Entry::Plain, State::NotNeeded),
        Bhb::Loop(_) if n.clrbhb => (Entry::Clrbhb, State::On),
        Bhb::Loop(k) => (Entry::Loop(k), State::On),
        Bhb::Firmware if wa3 => (Entry::Firmware(WORKAROUND_3), State::On),
        Bhb::Firmware => (Entry::Plain, State::Unmitigated),
        Bhb::Unknown if n.clrbhb => (Entry::Clrbhb, State::On),
        Bhb::Unknown if wa3 => (Entry::Firmware(WORKAROUND_3), State::On),
        Bhb::Unknown => (Entry::Plain, State::Unconfirmed),
    };
    Choice { entry, v2, bhb }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn choice_follows_need_and_firmware() {
        let a72 = need(midr(0xd08, 0), 0, 0, 0);
        assert_eq!(
            choose(a72, true, false),
            Choice { entry: Entry::Firmware(WORKAROUND_1), v2: State::On, bhb: State::On }
        );
        assert_eq!(
            choose(a72, false, false),
            Choice { entry: Entry::Loop(8), v2: State::Unmitigated, bhb: State::On }
        );
        let a76 = need(midr(0xd0b, 4), CSV2_1, 0, 0);
        assert_eq!(choose(a76, false, false).entry, Entry::Loop(24));
        assert_eq!(choose(need(midr(0xd0b, 4), CSV2_1, 0, 1 << 28), false, false).entry, Entry::Clrbhb);
        let a73 = need(midr(0xd09, 0), CSV2_1, 0, 0);
        assert_eq!(choose(a73, false, true).entry, Entry::Firmware(WORKAROUND_3));
        assert_eq!(choose(a73, false, false).bhb, State::Unmitigated);
        let foreign = need(Midr(0x000f_0510), 0, 0, 0);
        assert_eq!(choose(foreign, false, false), Choice { entry: Entry::Plain, v2: State::NotNeeded, bhb: State::Unconfirmed });
        assert_eq!(choose(foreign, false, true).entry, Entry::Firmware(WORKAROUND_3));
        let a53 = need(midr(0xd03, 4), 0, 0, 0);
        assert_eq!(choose(a53, true, true), Choice { entry: Entry::Plain, v2: State::NotNeeded, bhb: State::NotNeeded });
    }

    fn midr(part: u16, variant: u8) -> Midr {
        Midr((0x41 << 24) | (u64::from(variant) << 20) | (0xf << 16) | (u64::from(part) << 4))
    }

    const CSV2_1: u64 = 1 << 56;

    #[test]
    fn table_one_loop_counts() {
        for (part, k) in [
            (0xd07, 8),
            (0xd08, 8),
            (0xd0b, 24),
            (0xd0c, 24),
            (0xd0d, 24),
            (0xd41, 32),
            (0xd44, 32),
            (0xd47, 32),
            (0xd49, 32),
            (0xd40, 32),
            (0xd4d, 38),
            (0xd81, 38),
            (0xd4e, 132),
            (0xd4f, 132),
        ] {
            assert_eq!(bhb_loop(midr(part, 0)), Some(k), "{part:#x}");
        }
    }

    /// Cortex-A76 (QEMU, матрица): CSV2 есть, ECBHB нет — цикл 24, прошивка для v2 не нужна.
    #[test]
    fn cortex_a76_needs_loop_24() {
        let n = need(midr(0xd0b, 4), CSV2_1, 0, 0);
        assert_eq!(n, Need { v2_firmware: false, bhb: Bhb::Loop(24), clrbhb: false });
    }

    /// Cortex-A72 r0p3 (QEMU): без CSV2 — v2 прошивкой, BHB — цикл 8 (примеч. 1).
    #[test]
    fn cortex_a72_r0_needs_v2_firmware_and_loop_8() {
        let n = need(midr(0xd08, 0), 0, 0, 0);
        assert!(n.v2_firmware);
        assert_eq!(n.bhb, Bhb::Loop(8));
        assert!(!need(midr(0xd08, 1), CSV2_1, 0, 0).v2_firmware, "r1p0 — CSV2 есть");
    }

    /// Плата: Cortex-A720 с ECBHB — не затронут; Cortex-A520 в таблице нет — не затронут.
    #[test]
    fn board_cores() {
        let ecbhb = 1 << 60;
        assert_eq!(need(midr(0xd81, 0), 2 << 56, ecbhb, 0).bhb, Bhb::Unaffected);
        assert_eq!(need(midr(0xd81, 0), 2 << 56, 0, 0).bhb, Bhb::Loop(38), "без ECBHB — цикл 38");
        assert_eq!(need(midr(0xd80, 0), 2 << 56, 0, 0).bhb, Bhb::Unaffected);
        assert_eq!(need(midr(0xd03, 0), 0, 0, 0), Need { v2_firmware: false, bhb: Bhb::Unaffected, clrbhb: false }, "A53");
    }

    #[test]
    fn a73_a75_only_firmware() {
        assert_eq!(need(midr(0xd09, 0), CSV2_1, 0, 0).bhb, Bhb::Firmware);
        assert!(need(midr(0xd0a, 0), 0, 0, 0).v2_firmware);
    }

    #[test]
    fn foreign_models_are_unknown_and_clrbhb_is_seen() {
        let n = need(Midr(0x000f_0510), 0, 0, 1 << 28);
        assert_eq!(n.bhb, Bhb::Unknown);
        assert!(n.clrbhb && !n.v2_firmware);
    }
}
