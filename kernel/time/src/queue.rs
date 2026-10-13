//! Очередь таймеров одного ЦП-ядра. Ёмкость фиксирована (без выделения памяти),
//! операции линейные по числу таймеров — для десятков записей это быстрее кучи;
//! иерархическое колесо для тысяч грубых таймеров — следующий шаг (раздел 13.2).

pub const CAPACITY: usize = 128;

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
    items: [Option<Timer<T>>; CAPACITY],
    /// Занятых записей.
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

    pub fn insert(
        &mut self,
        deadline: u64,
        slack: u64,
        period: u64,
        payload: T,
    ) -> Result<TimerId, Full> {
        let slot = self.items.iter().position(Option::is_none).ok_or(Full)?;
        let id = TimerId(self.next_id);
        self.next_id = self.next_id.wrapping_add(1).max(1);
        self.items[slot] = Some(Timer {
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
        match self
            .items
            .iter_mut()
            .find(|t| t.is_some_and(|t| t.id == id))
        {
            Some(slot) => {
                *slot = None;
                self.count -= 1;
                true
            }
            None => false,
        }
    }

    /// Снять все таймеры, чья нагрузка подходит под `f`; сколько снято.
    pub fn cancel_where(&mut self, mut f: impl FnMut(&T) -> bool) -> usize {
        let mut n = 0;
        for slot in &mut self.items {
            if slot.as_ref().is_some_and(|t| f(&t.payload)) {
                *slot = None;
                n += 1;
            }
        }
        self.count -= n;
        n
    }

    /// Когда должен сработать аппаратный таймер: самый ранний «крайний срок»
    /// (дедлайн + допуск). К этому моменту истекут все таймеры с дедлайном не
    /// позже — они обработаются за одно прерывание.
    pub fn next_fire(&self) -> Option<u64> {
        self.items
            .iter()
            .flatten()
            .map(|t| t.deadline.saturating_add(t.slack))
            .min()
    }

    /// Истёкший к `now` таймер с самым ранним дедлайном; периодический тут же
    /// возвращается в очередь со следующим сроком (без дрейфа: от дедлайна, не от now).
    pub fn pop_expired(&mut self, now: u64) -> Option<Timer<T>> {
        let (i, _) = self
            .items
            .iter()
            .enumerate()
            .filter_map(|(i, t)| t.map(|t| (i, t.deadline)))
            .filter(|&(_, d)| d <= now)
            .min_by_key(|&(_, d)| d)?;
        let timer = self.items[i].take()?;
        if timer.period > 0 {
            self.items[i] = Some(Timer {
                deadline: timer.deadline.saturating_add(timer.period),
                ..timer
            });
        } else {
            self.count -= 1;
        }
        Some(timer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn capacity_and_ids() {
        let mut q = TimerQueue::new();
        let ids: Vec<_> = (0..CAPACITY as u64)
            .map(|i| q.insert(i, 0, 0, ()).unwrap())
            .collect();
        assert_eq!(q.insert(0, 0, 0, ()), Err(Full));
        assert_eq!(q.len(), CAPACITY);
        let mut sorted = ids.clone();
        sorted.dedup();
        assert_eq!(sorted.len(), ids.len(), "идентификаторы уникальны");
        assert!(q.cancel(ids[10]));
        assert!(q.insert(5, 0, 0, ()).is_ok(), "место освободилось");
    }
}
