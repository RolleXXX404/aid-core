// SPDX-License-Identifier: Apache-2.0
//! Время ядра без unsafe (раздел 13): перевод тиков системного счётчика в
//! наносекунды и очередь таймеров с допуском (slack), позволяющим объединять
//! срабатывания (раздел 13.2). Аппаратный таймер программируется только на
//! ближайшее нужное событие — периодического тика нет (раздел 9.8).
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod histogram;
pub mod queue;
pub mod rate;
pub mod replenish;
pub mod share;

pub use queue::{Timer, TimerId, TimerQueue};

/// Срок одной порции работы. После каждого законченного элемента
/// учитываем время на ещё один такой же. У первой пробы в длительность
/// входит и подготовка порции. Вызывающий отдельно ограничивает число
/// элементов: на грубых часах длительность может оказаться нулевой.
pub struct StepLimit {
    until: u64,
    previous: u64,
}

impl StepLimit {
    pub fn new(start: u64, budget: u64) -> Self {
        Self {
            until: start.saturating_add(budget),
            previous: start,
        }
    }

    /// Первый элемент исполняется всегда. После перехода часов назад
    /// или достижения срока продолжать эту порцию нельзя.
    pub fn can_continue(&mut self, now: u64) -> bool {
        let Some(cost) = now.checked_sub(self.previous) else {
            return false;
        };
        self.previous = now;
        self.until.saturating_sub(now) > cost
    }
}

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

    /// Дальний программный срок может не помещаться в диапазон
    /// сравнения аппаратного таймера или интервал хоста KVM. Оставляем
    /// его в очереди; по промежуточному IRQ заново выбираем ближайший.
    /// Для частоты из CNTFRQ (32 бита) шаг не превышает суток и 2^48 тиков.
    pub fn compare_at(&self, now: u64, deadline: u64) -> u64 {
        let step = self.freq.saturating_mul(86_400).min(1 << 48);
        deadline.min(now.saturating_add(step))
    }

    /// Тики → наносекунды.
    pub const fn ns(&self, ticks: u64) -> u64 {
        // Дробная часть после округления нулевая только при точном
        // целом отношении: расстояние до следующего целого иначе
        // не меньше 1/freq > 2^-64. При переполнении тот же остаток.
        if self.mult as u64 == 0 {
            return ticks.wrapping_mul((self.mult >> 64) as u64);
        }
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
        // Произведение помещается в u64 (сроки до минут при частотах до ГГц) — аппаратное
        // деление; иначе — точная формула u128 (вызов деления на ≈100 инструкций; AID Labs H17).
        if let Some(p) = ns.checked_mul(self.freq) {
            return p.div_ceil(1_000_000_000);
        }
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
    #[test]
    fn limit_allows_the_next_element_only_with_time_to_spare() {
        for start in [0, 20, 1_000_000_000, u64::MAX - 6, u64::MAX] {
            for span in 0..=20 {
                for times in [[0, 1, 8, 8], [3, 1, 1, 2], [5, 5, 5, 5], [1, 3, 2, 1]] {
                    let mut limit = StepLimit::new(start, span);
                    let until = (u128::from(start) + u128::from(span)).min(u128::from(u64::MAX));
                    let mut at = start;
                    for delta in times {
                        let next = at.saturating_add(delta);
                        let fits = u128::from(next) + u128::from(next - at) < until;
                        assert_eq!(limit.can_continue(next), fits);
                        if !fits {
                            break;
                        }
                        at = next;
                    }
                }
            }
        }
        let mut limit = StepLimit::new(100, 100);
        assert!(limit.can_continue(101));
        assert!(!limit.can_continue(100));
    }

    #[test]
    fn first_tick_over_ten_microseconds_matches_the_report() {
        for hz in [1, 19_200_000, 24_000_000, 62_500_000, 100_000_000, 1_000_000_000, u32::MAX as u64] {
            let clock = super::Clock::new(hz);
            let boundary = clock.ticks(10_001);
            assert_ne!(boundary, 0);
            for tick in boundary.saturating_sub(10)..=boundary + 10 {
                assert_eq!(tick >= boundary, clock.ns(tick) > 10_000, "{hz} Гц: {tick}");
            }
        }
    }

    #[test]
    fn distant_comparison_does_not_expire_or_shorten_the_logical_timer() {
        for hz in [1, 24_000_000, 62_500_000, 1_000_000_000, u32::MAX as u64] {
            let c = super::Clock::new(hz);
            let now = 12_220_000_000_000;
            let checkpoint = c.compare_at(now, u64::MAX);
            assert!(checkpoint > now && checkpoint - now <= 1 << 48);
            assert!(c.ns(checkpoint - now) <= 86_400_000_000_000);
            assert_eq!(c.compare_at(now, now - 1), now - 1);
            assert_eq!(c.compare_at(now, now + 1), now + 1);
            assert_eq!(c.compare_at(u64::MAX - 1, u64::MAX), u64::MAX);
            let mut queue = super::TimerQueue::new();
            let far = queue.insert(u64::MAX, 0, 0, ()).unwrap();
            let near = queue.insert(now + 7, 0, 0, ()).unwrap();
            assert_eq!(c.compare_at(now, queue.next_fire().unwrap()), now + 7);
            assert_eq!(queue.pop_expired(now + 7).unwrap().id, near);
            assert!(queue.pop_expired(checkpoint).is_none());
            assert_eq!(queue.next_fire(), Some(u64::MAX));
            assert!(queue.cancel(far));
            assert_eq!(queue.next_fire(), None);
        }
    }

    use super::*;

    #[test]
    fn nanoseconds_match_checked_multiplication_at_every_boundary() {
        let mut state = 0x5ca1_ab1e_9137_5271u64;
        let mut random = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for i in 0..4096 {
            let hz = match i {
                0..=9 => [0, 1, 19_200_000, 24_000_000, 62_500_000, 999_999_999,
                          1_000_000_000, 1_000_000_001, u32::MAX as u64, u64::MAX][i],
                _ => random() >> (random() % 64),
            };
            let c = Clock::new(hz);
            let freq = u128::from(hz.max(1));
            let mult = (1_000_000_000u128 << 64).div_ceil(freq);
            let edge = (u128::MAX / mult).min(u128::from(u64::MAX)) as u64;
            assert_eq!(mult as u64 == 0, 1_000_000_000u128.is_multiple_of(freq));
            for ticks in [0, 1, edge - 1, edge, edge.saturating_add(1), u64::MAX]
                .into_iter().chain((0..32).map(|_| random()))
            {
                let product = u128::from(ticks).checked_mul(mult);
                assert_eq!(ticks <= edge, product.is_some(), "{hz} Гц: {ticks}");
                let expected = product.map_or_else(
                    || u128::from(ticks) * 1_000_000_000 / freq,
                    |n| n >> 64,
                );
                assert_eq!(c.ns(ticks), expected as u64, "{hz} Гц: {ticks}");
            }
        }
    }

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

    /// Прежняя формула (деление u128): быстрый путь обязан давать то же до бита.
    fn ticks_u128(freq: u64, ns: u64) -> u64 {
        let t = (ns as u128 * freq as u128).div_ceil(1_000_000_000);
        u64::try_from(t).unwrap_or(u64::MAX)
    }

    #[test]
    fn ticks_match_wide_formula() {
        let mut seed = 0x0123_4567_89ab_cdefu64;
        let mut rand = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for freq in [1, 19_200_000, 24_000_000, 62_500_000, 1_000_000_000, 2_000_000_000, 3_999_999_999] {
            let c = Clock::new(freq);
            // Граница быстрого пути: произведение ровно у предела u64 и сразу за ним.
            let edge = u64::MAX / freq;
            for ns in [0, 1, 999_999_999, 1_000_000_000, edge - 1, edge, edge.saturating_add(1), u64::MAX] {
                assert_eq!(c.ticks(ns), ticks_u128(freq, ns), "{freq} {ns}");
            }
            for _ in 0..20_000 {
                let ns = rand() >> (rand() % 64);
                assert_eq!(c.ticks(ns), ticks_u128(freq, ns), "{freq} {ns}");
            }
        }
    }
}
