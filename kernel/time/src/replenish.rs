// SPDX-License-Identifier: Apache-2.0
//! Пополнения бюджетов одного ЦП. У каждого слота потока есть место
//! для одного срока независимо от заполнения общей очереди таймеров.
#![forbid(unsafe_code)]

use crate::TimerId;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Alarm {
    pub at: u64,
    pub slot: u32,
    pub incarnation: u32,
    pub id: TimerId,
}

impl Alarm {
    const EMPTY: Self = Self {
        at: 0,
        slot: 0,
        incarnation: 0,
        id: TimerId(0),
    };

    fn key(self) -> (u64, u32) {
        (self.at, self.slot)
    }
}

/// Двоичная куча с обратным индексом. Ближайший срок читается за O(1),
/// замена и снятие за O(log N). Только владелец очереди меняет её.
pub struct Alarms<const N: usize> {
    heap: [Alarm; N],
    pos: [u16; N],
    len: usize,
    serial: u32,
}

impl<const N: usize> Default for Alarms<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Alarms<N> {
    const VACANT: u16 = u16::MAX;

    pub const fn new() -> Self {
        assert!(N <= u16::MAX as usize);
        Self {
            heap: [Alarm::EMPTY; N],
            pos: [Self::VACANT; N],
            len: 0,
            serial: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn next_fire(&self) -> Option<u64> {
        self.heap.first().filter(|_| !self.is_empty()).map(|a| a.at)
    }

    fn put(&mut self, i: usize, a: Alarm) {
        self.pos[a.slot as usize] = i as u16;
        self.heap[i] = a;
    }

    fn repair(&mut self, mut i: usize, a: Alarm) {
        while i > 0 {
            let parent = (i - 1) / 2;
            if self.heap[parent].key() <= a.key() {
                break;
            }
            self.put(i, self.heap[parent]);
            i = parent;
        }
        while 2 * i + 1 < self.len {
            let mut child = 2 * i + 1;
            if child + 1 < self.len && self.heap[child + 1].key() < self.heap[child].key() {
                child += 1;
            }
            if self.heap[child].key() >= a.key() {
                break;
            }
            self.put(i, self.heap[child]);
            i = child;
        }
        self.put(i, a);
    }

    /// Ошибка возможна только для номера вне таблицы потоков. Повторная
    /// постановка заменяет срок на месте и меняет номер даже при `at` прежнем.
    pub fn arm(&mut self, slot: u32, incarnation: u32, at: u64) -> Option<TimerId> {
        let pos = *self.pos.get(slot as usize)?;
        let i = if pos == Self::VACANT {
            self.len += 1;
            self.len - 1
        } else {
            usize::from(pos)
        };
        self.serial = self.serial.wrapping_add(1).max(1);
        if pos != Self::VACANT && self.serial == self.heap[i].id.0 {
            self.serial = self.serial.wrapping_add(1).max(1);
        }
        let id = TimerId(self.serial);
        self.repair(
            i,
            Alarm {
                at,
                slot,
                incarnation,
                id,
            },
        );
        Some(id)
    }

    fn remove(&mut self, i: usize) -> Alarm {
        let alarm = self.heap[i];
        self.pos[alarm.slot as usize] = Self::VACANT;
        self.len -= 1;
        if i < self.len {
            self.repair(i, self.heap[self.len]);
        }
        alarm
    }

    pub fn cancel(&mut self, slot: u32, id: TimerId) -> bool {
        let Some(&pos) = self.pos.get(slot as usize) else {
            return false;
        };
        if pos == Self::VACANT || self.heap[usize::from(pos)].id != id {
            return false;
        }
        self.remove(usize::from(pos));
        true
    }

    pub fn pop_expired(&mut self, now: u64) -> Option<Alarm> {
        self.next_fire()
            .filter(|&at| at <= now)
            .map(|_| self.remove(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_sets_replacement_reuse_and_wrap() {
        let mut q = Alarms::<256>::new();
        let first = q.arm(0, 1, u64::MAX).unwrap();
        for i in 1..256 {
            assert!(q.arm(i, 1, (i % 3).into()).is_some());
        }
        assert_eq!(q.len(), 256);
        assert_eq!(q.arm(256, 1, 10), None);
        assert!(!q.cancel(u32::MAX, first));
        q.serial = u32::MAX;
        let next = q.arm(0, 2, 0).unwrap();
        assert_ne!(next, first);
        assert_ne!(next.0, 0);
        assert!(!q.cancel(0, first));
        assert_eq!(
            q.pop_expired(0),
            Some(Alarm {
                at: 0,
                slot: 0,
                incarnation: 2,
                id: next
            })
        );
        assert!(q.arm(0, 3, u64::MAX).is_some());
        let mut last = (0, 0);
        while let Some(a) = q.pop_expired(u64::MAX) {
            assert!(last < a.key());
            last = a.key();
        }
        assert_eq!(last, (u64::MAX, 0));
        assert!(q.is_empty());
    }

    #[test]
    fn reschedule_and_cancel_match_independent_table() {
        const N: usize = 29;
        let mut q = Alarms::<N>::new();
        let mut model = [None::<Alarm>; N];
        let mut x = 0x6bb4_71c2u32;
        for step in 0..50_000 {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            let i = x as usize % N;
            let slot = i as u32;
            let at = u64::from(x >> 24);
            match (x >> 16) & 3 {
                0 => {
                    let id = model[i].map_or(TimerId(0), |a| a.id);
                    assert_eq!(q.cancel(slot, id), model[i].take().is_some());
                }
                1 => {
                    let want = model
                        .iter()
                        .flatten()
                        .min_by_key(|a| a.key())
                        .copied()
                        .filter(|a| a.at <= at);
                    assert_eq!(q.pop_expired(at), want);
                    if let Some(a) = want {
                        model[a.slot as usize] = None;
                    }
                }
                _ => {
                    let id = q.arm(slot, step, at).unwrap();
                    if let Some(old) = model[i] {
                        assert!(!q.cancel(slot, old.id));
                    }
                    model[i] = Some(Alarm {
                        at,
                        slot,
                        incarnation: step,
                        id,
                    });
                }
            }
            assert_eq!(q.next_fire(), model.iter().flatten().map(|a| a.at).min());
            assert_eq!(q.len(), model.iter().flatten().count());
        }
    }
}
