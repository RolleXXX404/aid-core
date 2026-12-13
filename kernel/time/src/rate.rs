// SPDX-License-Identifier: Apache-2.0
//! Бюджет по скорости (Н3, ADR 059): ведро GCRA — «виртуальное расписание» (ITU-T I.371) с
//! одним словом состояния, теоретическим временем прихода (TAT). Ведро на `burst` единиц полно
//! вначале и пополняется со скоростью `rate` единиц в секунду; вызов стоимостью `cost`
//! проходит, только если помещается целиком, иначе отказ — и состояние не меняется. Одно слово
//! — значит, ядро меняет его одним CAS, без блокировки.

/// Ведро: скорость пополнения (единиц в секунду) и ёмкость (в наносекундах пополнения).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bucket {
    rate: u64,
    burst_ns: u64,
}

impl Bucket {
    /// Ведро на `burst` единиц, `rate` единиц в секунду (0 — как 1).
    pub const fn new(rate: u64, burst: u64) -> Bucket {
        let rate = if rate == 0 { 1 } else { rate };
        Bucket {
            rate,
            burst_ns: ns_for(rate, burst),
        }
    }

    /// За сколько наносекунд ведро набирает `units`.
    pub const fn ns(&self, units: u64) -> u64 {
        ns_for(self.rate, units)
    }

    /// Вызов стоимостью `cost` в момент `now` (нс) при состоянии `tat`: новое состояние, если
    /// проходит; `None` — отказ (вызов дороже ёмкости не проходит никогда; долг, не
    /// помещающийся в слово, — тоже). Нулевое состояние — ведро полно.
    pub const fn admit(&self, tat: u64, now: u64, cost: u64) -> Option<u64> {
        let start = if tat > now { tat } else { now };
        match start.checked_add(self.ns(cost)) {
            Some(next) if next - now <= self.burst_ns => Some(next),
            _ => None,
        }
    }

    /// Ведро с ценой, известной только после вызова (время печати): вызов в момент `now`
    /// проходит, пока долг меньше ёмкости. Цену списывает `charge` после вызова — значит, ведро
    /// перебирает не больше цены одного вызова.
    pub const fn has_room(&self, tat: u64, now: u64) -> bool {
        tat < now.saturating_add(self.burst_ns)
    }

    /// Списать цену `cost` вызова, начатого в момент `start`: новое состояние. Долг из прошлого,
    /// погашенный простоем, не копится: отсчёт — от начала вызова.
    pub const fn charge(&self, tat: u64, start: u64, cost: u64) -> u64 {
        let from = if tat > start { tat } else { start };
        from.saturating_add(self.ns(cost))
    }
}

const fn ns_for(rate: u64, units: u64) -> u64 {
    let ns = units as u128 * 1_000_000_000 / rate as u128;
    if ns > u64::MAX as u128 {
        u64::MAX
    } else {
        ns as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Числа ADR 059: 8 КиБ/с, запас 32 КиБ.
    const B: Bucket = Bucket::new(8192, 32768);
    const SEC: u64 = 1_000_000_000;

    #[test]
    fn full_bucket_gives_burst_then_refuses() {
        let (mut tat, now) = (0, 100 * SEC);
        let mut took = 0;
        while let Some(next) = B.admit(tat, now, 1024) {
            tat = next;
            took += 1024;
        }
        assert_eq!(took, 32768, "запас целиком, не больше");
        // Отказ состояния не меняет: и маленький вызов не проходит в тот же момент.
        assert_eq!(B.admit(tat, now, 1), None);
    }

    #[test]
    fn bucket_refills_at_rate_and_not_beyond_burst() {
        let now = 50 * SEC;
        let tat = B.admit(0, now, 32768).unwrap();
        assert_eq!(B.admit(tat, now, 1), None);
        // Через 1/8 с — ровно 1 КиБ.
        assert_eq!(B.ns(1024), SEC / 8);
        assert!(B.admit(tat, now + SEC / 8, 1024).is_some());
        assert_eq!(B.admit(tat, now + SEC / 8 - 1, 1024), None);
        // Долгий простой копит не больше запаса.
        let later = now + 3600 * SEC;
        let tat = B.admit(tat, later, 32768).unwrap();
        assert_eq!(B.admit(tat, later, 1), None);
    }

    #[test]
    fn cost_over_burst_never_passes_and_extremes_do_not_overflow() {
        assert_eq!(B.admit(0, 10 * SEC, 32769), None);
        assert_eq!(B.admit(0, u64::MAX, 1), None, "время у предела — насыщение, не перенос");
        assert!(B.admit(0, u64::MAX - SEC, 8192).is_some());
        assert_eq!(B.admit(u64::MAX, 0, 0), None, "долг до конца времён");
        assert_eq!(Bucket::new(0, 1).ns(1), SEC, "скорость 0 — как 1");
        assert_eq!(B.ns(u64::MAX), u64::MAX);
    }

    /// Доля времени консоли (ADR 059): 1/8 времени, запас — 1 с занятой консоли; цена — время
    /// печати, известное только после неё.
    const T: Bucket = Bucket::new(SEC / 8, SEC);

    #[test]
    fn post_paid_bucket_admits_while_not_in_debt_and_charges_after() {
        let now = 100 * SEC;
        assert!(T.has_room(0, now), "полное ведро");
        // Печать 300 мс: долг — 300 мс × 8 = 2,4 с от начала вызова.
        let tat = T.charge(0, now, 300_000_000);
        assert_eq!(tat, now + 2_400_000_000);
        // Запас — 8 с долга: ещё три таких вызова, четвёртый — уже сверх запаса.
        let mut tat = tat;
        for _ in 0..3 {
            assert!(T.has_room(tat, now));
            tat = T.charge(tat, now, 300_000_000);
        }
        assert!(!T.has_room(tat, now), "долг 9,6 с — больше запаса 8 с");
        // Через 1,6 с долг снова меньше запаса — вызов пройдёт (и переберёт не больше своей цены).
        assert!(!T.has_room(tat, now + 1_600_000_000));
        assert!(T.has_room(tat, now + 1_600_000_001));
    }

    #[test]
    fn post_paid_charge_starts_from_call_not_from_old_debt() {
        // Давний долг погашен простоем: цена отсчитывается от начала вызова.
        assert_eq!(T.charge(5 * SEC, 60 * SEC, 1_000), 60 * SEC + 8_000);
        // Долг в будущем — копится.
        assert_eq!(T.charge(70 * SEC, 60 * SEC, 1_000), 70 * SEC + 8_000);
        // Насыщение, не перенос.
        assert_eq!(T.charge(u64::MAX - 1, 0, SEC), u64::MAX);
        assert!(T.has_room(u64::MAX - SEC, u64::MAX), "время у предела — насыщение");
    }
}
