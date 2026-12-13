// SPDX-License-Identifier: Apache-2.0
//! Эрраты ЦП-ядер, которые обходит ядро. Решение — по MIDR каждого ЦП-ядра: самомодификации
//! кода нет (ADR 018), поэтому обход — заранее собранный вариант кода, который ЦП-ядро
//! выбирает себе при запуске.
//!
//! Не обходится, потому что ядро этого не делает: Cortex-A720 #3456091 и Cortex-X4 #3194386
//! (запись PSTATE.SSBS не действует на последующие спекулятивные инструкции) — ядро SSBS не
//! переключает.

use crate::midr::Midr;

/// Набор эррат ЦП-ядра.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Errata(u32);

impl Errata {
    pub const NONE: Errata = Errata(0);
    /// Спекулятивная непривилегированная загрузка может прочесть привилегированные данные
    /// через побочный канал кэша: Cortex-A520 #2966298 (r0p0–r0p1), Cortex-A510 #3117295
    /// (все ревизии). Обход: перед возвратом в EL0, после последнего обращения к памяти, —
    /// локальный TLBI (любой адрес) и DSB NSH.
    pub const SPEC_UNPRIV_LOAD: Errata = Errata(1);

    pub const fn contains(self, e: Errata) -> bool {
        self.0 & e.0 == e.0
    }

    pub const fn union(self, e: Errata) -> Errata {
        Errata(self.0 | e.0)
    }
}

/// Эрраты ЦП-ядра с этим MIDR.
pub const fn errata(midr: Midr) -> Errata {
    let mut e = Errata::NONE;
    if midr.implementer() == 0x41 {
        match midr.part() {
            // Cortex-A510.
            0xd46 => e = e.union(Errata::SPEC_UNPRIV_LOAD),
            // Cortex-A520 r0p0–r0p1.
            0xd80 if midr.variant() == 0 && midr.revision() <= 1 => {
                e = e.union(Errata::SPEC_UNPRIV_LOAD)
            }
            _ => {}
        }
    }
    e
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_unpriv_load_by_revision() {
        let a520 = |rev: u64| Midr(0x410f_d800 | rev);
        assert!(errata(a520(0)).contains(Errata::SPEC_UNPRIV_LOAD));
        assert!(errata(a520(1)).contains(Errata::SPEC_UNPRIV_LOAD));
        assert_eq!(errata(a520(2)), Errata::NONE);
        // Cortex-A510 r1p3 — все ревизии.
        assert!(errata(Midr(0x411f_d463)).contains(Errata::SPEC_UNPRIV_LOAD));
        // Cortex-A720, Cortex-A53, чужой производитель с тем же номером модели.
        assert_eq!(errata(Midr(0x410f_d811)), Errata::NONE);
        assert_eq!(errata(Midr(0x410f_d034)), Errata::NONE);
        assert_eq!(errata(Midr(0x610f_d800)), Errata::NONE);
    }
}
