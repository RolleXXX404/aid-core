// SPDX-License-Identifier: Apache-2.0
//! Ранги блокировок (как в ginux): у блокировки из записанного порядка (`CLAUDE.md`) есть
//! ранг 1..=15, ЦП-ядро помнит, какие ранги у него взяты, и блокировку ранга ниже уже
//! взятого брать нельзя — нарушение порядка видно сразу, а не взаимоблокировкой под нагрузкой.
//! Блокировки одного ранга вкладываются друг в друга, только если ранг это разрешает (две
//! CSpace — в порядке номеров процессов); иначе повторное взятие ранга — тоже нарушение (та же
//! блокировка дважды, два кольца). Ранг 0 — блокировка вне порядка, не проверяется.

/// Взятые ранги одного ЦП-ядра: по 4 бита счётчика на ранг (ранг 0 не хранится).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Held(pub u64);

/// Взять блокировку нельзя: старший уже взятый ранг (или сам ранг — счётчик переполнен).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Violation {
    pub rank: u8,
    pub held: u8,
}

pub const MAX_RANK: u8 = 15;

impl Held {
    fn count(self, rank: u8) -> u64 {
        (self.0 >> (4 * u32::from(rank))) & 0xf
    }

    /// Старший взятый ранг; 0 — ничего не взято.
    pub fn highest(self) -> u8 {
        // По четыре бита на ранг. Младшая единица даёт нулевой
        // результат для пустого набора, не меняя старших полубайтов.
        ((63 - (self.0 | 1).leading_zeros()) / 4) as u8
    }

    /// Взять блокировку ранга `rank`; `nests` — блокировки этого ранга вкладываются.
    pub fn acquire(self, rank: u8, nests: bool) -> Result<Held, Violation> {
        if rank == 0 {
            return Ok(self);
        }
        let rank = rank.min(MAX_RANK);
        let held = self.highest();
        let again = self.count(rank) != 0 && !nests;
        if held > rank || again || self.count(rank) == 0xf {
            return Err(Violation { rank, held });
        }
        Ok(Held(self.0 + (1 << (4 * u32::from(rank)))))
    }

    /// Отпустить блокировку ранга `rank` (в любом порядке: стражи живут сколько угодно).
    pub fn release(self, rank: u8) -> Held {
        let rank = rank.min(MAX_RANK);
        if rank == 0 || self.count(rank) == 0 {
            return self;
        }
        Held(self.0 - (1 << (4 * u32::from(rank))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascending_order_and_same_rank_nesting() {
        let h = Held::default().acquire(1, false).and_then(|h| h.acquire(2, true)).unwrap();
        let h = h.acquire(2, true).and_then(|h| h.acquire(3, false)).unwrap();
        assert_eq!(h.highest(), 3);
        // Отпускание — в любом порядке.
        let h = h.release(2).release(3).release(2);
        assert_eq!(h.highest(), 1);
        assert_eq!(h.release(1), Held::default());
    }

    #[test]
    fn descending_acquire_is_a_violation() {
        let h = Held::default().acquire(3, false).unwrap();
        assert_eq!(h.acquire(2, false), Err(Violation { rank: 2, held: 3 }));
        // Тот же ранг без вложения — нарушение (та же блокировка дважды, два кольца).
        assert_eq!(h.acquire(3, false), Err(Violation { rank: 3, held: 3 }));
        // Без ранга — не проверяется.
        assert_eq!(h.acquire(0, false), Ok(h));
    }

    #[test]
    fn counter_overflow_and_stray_release() {
        let mut h = Held::default();
        for _ in 0..15 {
            h = h.acquire(MAX_RANK, true).unwrap();
        }
        assert!(h.acquire(MAX_RANK, true).is_err());
        assert_eq!(Held::default().release(4), Held::default());
    }

    #[test]
    fn highest_matches_the_scan_for_every_rank_subset_and_count() {
        // Все сочетания занятых рангов, все значения старшего счётчика.
        for subset in 0..(1u64 << MAX_RANK) {
            let mut bits = 0;
            let mut expected = 0;
            for rank in 1..=MAX_RANK {
                if subset & (1 << (rank - 1)) != 0 {
                    bits |= 1u64 << (4 * rank);
                    expected = rank;
                }
            }
            for n in 1..=15 {
                let held = Held(bits * n);
                assert_eq!(held.highest(), expected);
                assert_eq!(Held(held.0 | 15).highest(), expected);
                if expected > 0 {
                    assert!(held.acquire(expected, false).is_err());
                    assert_eq!(held.acquire(expected, true).is_ok(), n < 15);
                }
            }
        }
    }
}
