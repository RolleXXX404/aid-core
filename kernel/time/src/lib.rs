//! Время ядра без unsafe (раздел 13): перевод тиков системного счётчика в
//! наносекунды и очередь таймеров с допуском (slack), позволяющим объединять
//! срабатывания (раздел 13.2). Аппаратный таймер программируется только на
//! ближайшее нужное событие — периодического тика нет (раздел 9.8).
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod queue;

pub use queue::{Timer, TimerId, TimerQueue};

/// Часы на системном счётчике: `ns = ticks * mult >> 64` без деления. Дробь
/// множителя 64-битная и округлена вверх: при 24 МГц и 19,2 МГц ошибка меньше
/// наносекунды за сотни лет, а при 62,5 МГц и 1 ГГц перевод точный.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Clock {
    freq: u64,
    mult: u128,
}

impl Clock {
    pub const fn new(freq: u64) -> Clock {
        let freq = if freq == 0 { 1 } else { freq };
        Clock {
            freq,
            mult: (1_000_000_000u128 << 64).div_ceil(freq as u128),
        }
    }

    pub const fn freq(&self) -> u64 {
        self.freq
    }

    /// Тики → наносекунды.
    pub const fn ns(&self, ticks: u64) -> u64 {
        match (ticks as u128).checked_mul(self.mult) {
            Some(p) => (p >> 64) as u64,
            // Через сотни лет работы — точный медленный путь.
            None => {
                let (s, rem) = (ticks / self.freq, ticks % self.freq);
                s.wrapping_mul(1_000_000_000)
                    .wrapping_add((rem as u128 * 1_000_000_000 / self.freq as u128) as u64)
            }
        }
    }

    /// Наносекунды → тики (с округлением вверх: таймер не сработает раньше срока; при
    /// частоте выше 1 ГГц огромный срок насыщается, а не обрезается до малого).
    pub const fn ticks(&self, ns: u64) -> u64 {
        let t = (ns as u128 * self.freq as u128).div_ceil(1_000_000_000);
        if t > u64::MAX as u128 {
            u64::MAX
        } else {
            t as u64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversions_for_common_frequencies() {
        let c = Clock::new(62_500_000); // QEMU до 9.0
        assert_eq!(c.ns(62_500_000), 1_000_000_000);
        assert_eq!(c.ns(1), 16);
        assert_eq!(c.ticks(1_000_000), 62_500);
        let g = Clock::new(1_000_000_000); // ARMv8.6+: 1 ГГц
        assert_eq!((g.ns(12345), g.ticks(12345)), (12345, 12345));
        let odd = Clock::new(24_000_000); // частая частота SoC
        assert_eq!(odd.ns(24_000_000 * 3600), 3600 * 1_000_000_000);
        assert_eq!(odd.ticks(1), 1, "вверх: не раньше срока");
        let qcom = Clock::new(19_200_000);
        assert_eq!(
            qcom.ns(19_200_000 * 86_400 * 365),
            86_400 * 365 * 1_000_000_000
        );
        // Год работы на 1 ГГц и предельные значения не ломают перевод.
        let year = 365 * 24 * 3600 * 1_000_000_000u64;
        assert_eq!(g.ns(year), year);
        assert_eq!(g.ns(u64::MAX), u64::MAX);
        let fast = Clock::new(2_000_000_000);
        assert_eq!(fast.ticks(u64::MAX), u64::MAX, "насыщение, а не обрезка");
    }
}
