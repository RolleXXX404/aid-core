// SPDX-License-Identifier: Apache-2.0
//! Топология ЦП-ядер без описания от прошивки (`cpu-map` нет): кластеры — по MPIDR.
//!
//! Достоверный источник — `cpu-map` в DT (на пути ACPI его строит загрузчик из PPTT, ADR 051);
//! здесь — запасная догадка, и она обязана понимать три раскладки MPIDR:
//! - SMT (бит MT): Aff0 — поток, Aff1 — ядро, кластер — Aff3:Aff2;
//! - DynamIQ (Cortex-A55/A75 и новее: у всех ЦП-ядер Aff0 = 0, MT нет): Aff1 — ядро, кластер —
//!   Aff3:Aff2 (на Orange Pi 6 Plus прежняя догадка давала «12 кластеров» из 12 ЦП-ядер);
//! - классическая (до DynamIQ, QEMU `virt`): Aff0 — ядро, кластер — Aff3:Aff2:Aff1.

use crate::Mpidr;

/// Число ЦП в статических таблицах ядра и в снимке топологии на хосте.
pub const MAX_CORES: usize = 128;

/// Как прочитана раскладка MPIDR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MpidrScheme {
    Smt,
    DynamIq,
    Classic,
}

impl MpidrScheme {
    pub const fn name(self) -> &'static str {
        match self {
            MpidrScheme::Smt => "smt",
            MpidrScheme::DynamIq => "dynamiq",
            MpidrScheme::Classic => "classic",
        }
    }
}

/// Раскладка MPIDR набора ЦП-ядер.
pub fn scheme(mpidrs: &[Mpidr]) -> MpidrScheme {
    if mpidrs.iter().any(|m| m.mt()) {
        MpidrScheme::Smt
    } else if mpidrs.len() > 1 && mpidrs.iter().all(|m| m.aff(0) == 0) {
        MpidrScheme::DynamIq
    } else {
        MpidrScheme::Classic
    }
}

/// Номера кластеров (по порядку первого появления) в `out[i]` для `mpidrs[i]`; ответ — раскладка
/// и число кластеров. `out` короче `mpidrs` — лишние ЦП-ядра не нумеруются.
pub fn clusters_by_mpidr(mpidrs: &[Mpidr], out: &mut [u16]) -> (MpidrScheme, usize) {
    let s = scheme(mpidrs);
    let shift = match s {
        MpidrScheme::Smt | MpidrScheme::DynamIq => 16,
        MpidrScheme::Classic => 8,
    };
    let mut keys = [0u64; 64];
    let mut n = 0usize;
    for (m, slot) in mpidrs.iter().zip(out.iter_mut()) {
        let key = m.affinity() >> shift;
        let id = match keys[..n].iter().position(|k| *k == key) {
            Some(id) => id,
            None if n < keys.len() => {
                keys[n] = key;
                n += 1;
                n - 1
            }
            // Кластеров больше 64 — остальные в последний: догадка, не повод паниковать.
            None => keys.len() - 1,
        };
        *slot = id as u16;
    }
    (s, n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(mpidrs: &[u64]) -> (MpidrScheme, usize, Vec<u16>) {
        let m: Vec<Mpidr> = mpidrs.iter().map(|&v| Mpidr(v)).collect();
        let mut out = vec![0u16; m.len()];
        let (s, n) = clusters_by_mpidr(&m, &mut out);
        (s, n, out)
    }

    #[test]
    fn dynamiq_board_is_one_cluster_not_twelve() {
        // Orange Pi 6 Plus (CIX P1): A720 0xa00, 0xb00, A520 0x000..0x300, A720 0x400..0x900.
        let cix: Vec<u64> = [0xa00, 0xb00, 0x0, 0x100, 0x200, 0x300, 0x400, 0x500, 0x600, 0x700, 0x800, 0x900].to_vec();
        let (s, n, out) = ids(&cix);
        assert_eq!((s, n), (MpidrScheme::DynamIq, 1));
        assert!(out.iter().all(|&c| c == 0));
    }

    #[test]
    fn classic_clusters_by_aff1() {
        // QEMU virt, 2 кластера по 4: Aff1 — кластер, Aff0 — ядро.
        let (s, n, out) = ids(&[0x0, 0x1, 0x2, 0x3, 0x100, 0x101, 0x102, 0x103]);
        assert_eq!((s, n), (MpidrScheme::Classic, 2));
        assert_eq!(out, [0, 0, 0, 0, 1, 1, 1, 1]);
        // Одно ЦП-ядро с Aff0 = 0 — не DynamIQ, а классика из одного кластера.
        assert_eq!(ids(&[0x0]).0, MpidrScheme::Classic);
    }

    #[test]
    fn smt_and_multi_socket() {
        // SMT: MT, Aff0 — поток, Aff1 — ядро, Aff2 — кластер.
        let mt = 1u64 << 24;
        let (s, n, out) = ids(&[mt, mt | 1, mt | 0x100, mt | 0x101, mt | 0x1_0000, mt | 0x1_0001]);
        assert_eq!((s, n), (MpidrScheme::Smt, 2));
        assert_eq!(out, [0, 0, 0, 0, 1, 1]);
        // DynamIQ в двух сокетах (Aff3) и двух кластерах (Aff2).
        let (s, n, out) = ids(&[0x0, 0x100, 0x1_0000, 0x1_0100, 0x1_0000_0000, 0x1_0000_0100]);
        assert_eq!((s, n), (MpidrScheme::DynamIq, 3));
        assert_eq!(out, [0, 0, 1, 1, 2, 2]);
    }

    #[test]
    fn many_clusters_do_not_panic_and_short_out() {
        let many: Vec<u64> = (0..80u64).map(|i| i << 8 | 1).collect();
        let (s, n, out) = ids(&many);
        assert_eq!((s, n), (MpidrScheme::Classic, 64));
        assert_eq!(out[79], 63);
        let m = [Mpidr(0x0), Mpidr(0x100)];
        let mut short = [9u16; 1];
        assert_eq!(clusters_by_mpidr(&m, &mut short).1, 1);
    }
}
