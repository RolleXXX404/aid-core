// SPDX-License-Identifier: Apache-2.0
//! Очередь таймеров одного ЦП-ядра. Ёмкость фиксирована (без выделения памяти), записи лежат
//! плотно, в порядке постановки: операции линейные по числу *поставленных* таймеров, а не по
//! ёмкости (их на ЦП-ядре обычно единицы — срез, таймауты; AID Labs H16). Иерархическое колесо
//! для тысяч грубых таймеров — следующий шаг (раздел 13.2).

pub const CAPACITY: usize = 128;

// Номера делятся на 128 диапазонов. При неполной очереди хотя бы один целиком свободен.
const ID_RANGE: u32 = 1 << (u32::BITS - u128::BITS.ilog2());
const _: () = assert!(CAPACITY <= u128::BITS as usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TimerId(pub u32);

/// Таймер: срабатывает не раньше `deadline` и не позже `deadline + slack` (в тиках).
#[derive(Clone, Copy, Debug)]
pub struct Timer<T> {
    pub id: TimerId,
    pub deadline: u64,
    pub slack: u64,
    /// 0 — однократный.
    pub period: u64,
    pub payload: T,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

pub struct TimerQueue<T: Copy> {
    /// Записи `..count` заняты (в порядке постановки); за ними — свободные (там может лежать
    /// старое значение: его никто не читает, вставка перезаписывает).
    items: [Option<Timer<T>>; CAPACITY],
    count: usize,
    next_id: u32,
}

impl<T: Copy> Default for TimerQueue<T> {
    fn default() -> Self {
        TimerQueue::new()
    }
}

impl<T: Copy> TimerQueue<T> {
    pub const fn new() -> TimerQueue<T> {
        TimerQueue {
            items: [None; CAPACITY],
            count: 0,
            next_id: 1,
        }
    }

    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Занятые записи.
    fn live(&self) -> impl Iterator<Item = (usize, &Timer<T>)> {
        self.items[..self.count.min(CAPACITY)]
            .iter()
            .enumerate()
            .filter_map(|(i, t)| t.as_ref().map(|t| (i, t)))
    }

    /// Убрать запись `i`, сохранив порядок остальных.
    fn remove_at(&mut self, i: usize) {
        let n = self.count.min(CAPACITY);
        if i >= n {
            return;
        }
        for j in i..n - 1 {
            self.items[j] = self.items[j + 1];
        }
        self.count = n - 1;
    }

    /// При обороте счётчика долгий таймер может ещё держать номер. Проверяем сразу целый
    /// диапазон за один проход по очереди, остальные 2^25 − 1 вставок обходятся без поиска.
    #[cold]
    fn free_range(&self) -> u32 {
        let mut used = 0u128;
        for (_, t) in self.live() {
            used |= 1 << (t.id.0 / ID_RANGE);
        }
        let start = self.next_id / ID_RANGE;
        let skip = used.rotate_right(start).trailing_ones();
        (start + skip).wrapping_mul(ID_RANGE).max(1) // 0 — нет таймера
    }

    pub fn insert(
        &mut self,
        deadline: u64,
        slack: u64,
        period: u64,
        payload: T,
    ) -> Result<TimerId, Full> {
        if self.count >= CAPACITY {
            return Err(Full);
        }
        if self.next_id.is_multiple_of(ID_RANGE) {
            self.next_id = self.free_range();
        }
        let id = TimerId(self.next_id);
        self.next_id = self.next_id.wrapping_add(1);
        self.items[self.count] = Some(Timer {
            id,
            deadline,
            slack,
            period,
            payload,
        });
        self.count += 1;
        Ok(id)
    }

    pub fn cancel(&mut self, id: TimerId) -> bool {
        self.take(id).is_some()
    }

    /// Снять таймер `id` и вернуть его запись (владельцу — свой учёт); нет такого — `None`.
    pub fn take(&mut self, id: TimerId) -> Option<Timer<T>> {
        let (i, t) = self.live().find(|(_, t)| t.id == id).map(|(i, t)| (i, *t))?;
        self.remove_at(i);
        Some(t)
    }

    /// Снять все таймеры, чья нагрузка подходит под `f`; сколько снято.
    pub fn cancel_where(&mut self, mut f: impl FnMut(&T) -> bool) -> usize {
        let n = self.count.min(CAPACITY);
        let mut kept = 0;
        for i in 0..n {
            let Some(t) = self.items[i] else {
                continue;
            };
            if !f(&t.payload) {
                self.items[kept] = Some(t);
                kept += 1;
            }
        }
        self.count = kept;
        n - kept
    }

    /// Когда должен сработать аппаратный таймер: самый ранний «крайний срок»
    /// (дедлайн + допуск). К этому моменту истекут все таймеры с дедлайном не
    /// позже — они обработаются за одно прерывание.
    pub fn next_fire(&self) -> Option<u64> {
        self.live()
            .map(|(_, t)| t.deadline.saturating_add(t.slack))
            .min()
    }

    /// Истёкший к `now` таймер с самым ранним дедлайном (из равных — раньше поставленный);
    /// периодический тут же получает следующий срок на своём месте (без дрейфа: от дедлайна,
    /// не от now) — первый в будущем: пропущенные сроки (долгий участок с замаскированными
    /// прерываниями) не догоняются подряд в одном прерывании (AUD2-06), фаза сохраняется.
    /// При `now == u64::MAX` будущего срока нет: последняя выдача однократная (период 0),
    /// чтобы владелец снял запись с учёта и обработчик прерывания закончил обход.
    pub fn pop_expired(&mut self, now: u64) -> Option<Timer<T>> {
        let mut best: Option<(usize, u64)> = None;
        for (i, t) in self.live() {
            if t.deadline <= now && best.is_none_or(|(_, d)| t.deadline < d) {
                best = Some((i, t.deadline));
            }
        }
        let (i, _) = best?;
        let mut timer = self.items[i]?;
        if timer.period > 0 && now < u64::MAX {
            let mut next = timer.deadline.saturating_add(timer.period);
            if next <= now {
                // Отстал больше чем на период: следующий срок — первый после `now` (деление —
                // только на этом редком пути).
                let behind = (now - next) / timer.period + 1;
                next = next.saturating_add(behind.saturating_mul(timer.period));
            }
            self.items[i] = Some(Timer {
                deadline: next,
                ..timer
            });
        } else {
            timer.period = 0;
            self.remove_at(i);
        }
        Some(timer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// AUD2-06: периодический таймер, отставший на много периодов, срабатывает один раз, и
    /// следующий срок — первый после `now` на прежней фазе.
    #[test]
    fn periodic_timer_does_not_catch_up() {
        let mut q = TimerQueue::new();
        q.insert(100, 0, 10, 'p').unwrap();
        assert!(q.pop_expired(1_005).is_some());
        assert!(q.pop_expired(1_005).is_none(), "пропущенные сроки не догоняются");
        assert_eq!(q.next_fire(), Some(1_010), "фаза: 100 + 10·k");
        assert!(q.pop_expired(1_010).is_some());
        assert_eq!(q.next_fire(), Some(1_020));
    }

    #[test]
    fn order_and_coalescing() {
        let mut q = TimerQueue::new();
        let a = q.insert(200, 100, 0, 'a').unwrap(); // можно до 300
        let b = q.insert(250, 0, 0, 'b').unwrap(); // строго 250
        let c = q.insert(600, 0, 0, 'c').unwrap();
        assert_eq!(
            q.next_fire(),
            Some(250),
            "b обязывает к 250, a подождёт и сработает вместе с ним"
        );
        assert_eq!(
            q.pop_expired(199).map(|t| t.id),
            None,
            "до дедлайна — ничего"
        );
        // Аппаратный таймер срабатывает в 250: истекли и a, и b.
        assert_eq!(q.pop_expired(250).map(|t| t.id), Some(a));
        assert_eq!(q.pop_expired(250).map(|t| t.id), Some(b));
        assert_eq!(q.pop_expired(250).map(|t| t.id), None);
        assert_eq!(q.next_fire(), Some(600));
        assert_eq!(q.pop_expired(1000).map(|t| t.id), Some(c));
        assert!(q.is_empty());
        assert_eq!(q.next_fire(), None, "пусто — аппаратный таймер выключен");
    }

    #[test]
    fn periodic_without_drift_and_cancel() {
        let mut q = TimerQueue::new();
        let p = q.insert(100, 0, 100, ()).unwrap();
        // Обработка опоздала до 130: следующий срок — 200, а не 230.
        assert_eq!(q.pop_expired(130).map(|t| t.deadline), Some(100));
        assert_eq!(q.next_fire(), Some(200));
        assert_eq!(q.pop_expired(205).map(|t| t.deadline), Some(200));
        assert_eq!(q.len(), 1, "периодический остаётся в очереди");
        assert!(q.cancel(p));
        assert!(!q.cancel(p));
        assert!(q.is_empty());
    }

    #[test]
    fn cancel_by_payload() {
        let mut q = TimerQueue::new();
        for i in 0..10u32 {
            q.insert(u64::from(i), 0, 0, i % 3).unwrap();
        }
        assert_eq!(q.cancel_where(|&p| p == 1), 3);
        assert_eq!(q.len(), 7);
        assert_eq!(q.cancel_where(|&p| p == 1), 0);
        while let Some(t) = q.pop_expired(100) {
            assert_ne!(t.payload, 1);
        }
        assert!(q.is_empty());
    }

    /// Эталон: таймеры в порядке постановки; истёкший — самый ранний дедлайн, при равных —
    /// раньше поставленный.
    #[derive(Default)]
    struct Model {
        items: Vec<Timer<u32>>,
    }

    impl Model {
        fn next_fire(&self) -> Option<u64> {
            self.items.iter().map(|t| t.deadline.saturating_add(t.slack)).min()
        }

        fn pop_expired(&mut self, now: u64) -> Option<Timer<u32>> {
            let mut best: Option<usize> = None;
            for (i, t) in self.items.iter().enumerate() {
                if t.deadline <= now && best.is_none_or(|b| t.deadline < self.items[b].deadline) {
                    best = Some(i);
                }
            }
            let i = best?;
            let mut t = self.items[i];
            if t.period > 0 && now < u64::MAX {
                // Первый срок после `now` на прежней фазе (AUD2-06) — перебором, независимо от
                // формулы очереди.
                let mut next = t.deadline.saturating_add(t.period);
                while next <= now {
                    next = next.saturating_add(t.period);
                }
                self.items[i].deadline = next;
            } else {
                t.period = 0;
                self.items.remove(i);
            }
            Some(t)
        }
    }

    #[test]
    fn random_operations_match_model() {
        let mut q = TimerQueue::new();
        let mut m = Model::default();
        let mut seed = 0x9e37_79b9_7f4a_7c15u64;
        let mut rand = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut now = 0u64;
        for step in 0..20_000u32 {
            match rand() % 7 {
                // Сроки из узкого окна: равных дедлайнов много — проверяется порядок.
                0..=2 => {
                    let (d, s) = (now + rand() % 8, rand() % 3);
                    let p = if rand() % 5 == 0 { 1 + rand() % 4 } else { 0 };
                    match q.insert(d, s, p, step) {
                        Ok(id) => m.items.push(Timer { id, deadline: d, slack: s, period: p, payload: step }),
                        Err(Full) => assert_eq!(m.items.len(), CAPACITY),
                    }
                }
                3 if !m.items.is_empty() => {
                    let i = (rand() % m.items.len() as u64) as usize;
                    let id = m.items.remove(i).id;
                    assert!(q.cancel(id));
                    assert!(!q.cancel(id), "второй раз — нечего снимать");
                }
                4 => {
                    let k = rand() % 5;
                    let before = m.items.len();
                    m.items.retain(|t| u64::from(t.payload) % 5 != k);
                    let n = q.cancel_where(|&p| u64::from(p) % 5 == k);
                    assert_eq!(n, before - m.items.len());
                }
                _ => {
                    now += rand() % 4;
                    loop {
                        let (a, b) = (q.pop_expired(now), m.pop_expired(now));
                        assert_eq!(a.map(|t| (t.id, t.deadline, t.payload)), b.map(|t| (t.id, t.deadline, t.payload)));
                        if a.is_none() {
                            break;
                        }
                    }
                }
            }
            assert_eq!(q.len(), m.items.len());
            assert_eq!(q.next_fire(), m.next_fire(), "шаг {step}");
        }
        // На последнем тике каждый оставшийся таймер выдаётся ровно один раз.
        while let Some(expected) = m.pop_expired(u64::MAX) {
            let fired = q.pop_expired(u64::MAX).unwrap();
            assert_eq!((fired.id, fired.period), (expected.id, expected.period));
        }
        assert!(q.is_empty());
    }

    #[test]
    fn wrap_skips_live_timer_ids() {
        let mut q = TimerQueue::new();
        let periodic = q.insert(10, 0, 10, 'p').unwrap();
        let sleep = q.insert(100, 0, 0, 's').unwrap();
        // Долгие таймеры пережили оборот счётчика коротких срезов.
        q.next_id = u32::MAX;
        let last = q.insert(20, 0, 0, 'a').unwrap();
        let first = q.insert(30, 0, 0, 'b').unwrap();
        assert_ne!(first.0, 0, "ноль означает отсутствие таймера");
        assert_eq!(q.take(first).unwrap().payload, 'b');
        assert_eq!(q.take(last).unwrap().payload, 'a');
        assert_eq!(q.pop_expired(10).unwrap().id, periodic);
        assert!(q.cancel(periodic));
        assert_eq!(q.pop_expired(100).unwrap().id, sleep);
        assert!(q.is_empty());
    }

    #[test]
    fn last_free_id_range_is_found_across_wrap() {
        let mut q = TimerQueue::new();
        // По таймеру во всех диапазонах, кроме одного. Поиск начинается за ним
        // и должен обойти конец счётчика, не задев ни одной старой записи.
        let free = 5;
        for i in 0..u128::BITS {
            if i != free {
                q.next_id = i * ID_RANGE;
                let id = q.insert(1, 0, 0, i).unwrap();
                assert_ne!(id.0, 0);
                assert_eq!(id.0 / ID_RANGE, i);
            }
        }
        q.next_id = (free + 1) * ID_RANGE;
        let id = q.insert(2, 0, 0, free).unwrap();
        assert_eq!(id.0 / ID_RANGE, free);
        assert_eq!(q.take(id).unwrap().payload, free);
        assert_eq!(q.len(), CAPACITY - 1);
    }

    #[test]
    fn periodic_timer_stops_when_no_future_deadline_exists() {
        let mut q = TimerQueue::new();
        let last = q.insert(u64::MAX - 2, 0, 2, 'p').unwrap();
        q.pop_expired(u64::MAX - 2).unwrap();
        assert_eq!(q.next_fire(), Some(u64::MAX));
        let fired = q.pop_expired(u64::MAX).unwrap();
        assert_eq!((fired.id, fired.period), (last, 0));
        assert!(q.pop_expired(u64::MAX).is_none());
        assert!(q.is_empty());

        let overdue = q.insert(0, 0, 1, 'p').unwrap();
        let once = q.insert(u64::MAX, 0, 0, 's').unwrap();
        assert_eq!(q.pop_expired(u64::MAX).unwrap().id, overdue);
        assert_eq!(q.pop_expired(u64::MAX).unwrap().id, once);
        assert!(q.is_empty());
    }

    #[test]
    fn capacity_and_ids() {
        let mut q = TimerQueue::new();
        let ids: Vec<_> = (0..CAPACITY as u64)
            .map(|i| q.insert(i, 0, 0, ()).unwrap())
            .collect();
        assert_eq!(q.insert(0, 0, 0, ()), Err(Full));
        assert_eq!(q.len(), CAPACITY);
        let mut sorted = ids.clone();
        sorted.sort_unstable_by_key(|id| id.0);
        sorted.dedup();
        assert_eq!(sorted.len(), ids.len(), "идентификаторы уникальны");
        assert!(q.cancel(ids[10]));
        assert!(q.insert(5, 0, 0, ()).is_ok(), "место освободилось");
    }
}
