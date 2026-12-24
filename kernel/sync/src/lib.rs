// SPDX-License-Identifier: Apache-2.0
//! Синхронизация ядра без unsafe (разделы 3.5, 17.5). Почтовый ящик ЦП-ядра:
//! ограниченная очередь «много производителей — один потребитель» по схеме
//! Вьюкова (порядковый номер в каждом слоте) и флаг звонка для объединения SGI.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

pub mod claims;
pub mod ranks;
pub mod transmit;

use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

/// Слот очереди: 16 байт. Ящик рассчитан на «по сообщению от каждого ЦП-ядра»,
/// поэтому слотов много, и выравнивать каждый на строку кэша слишком дорого по памяти.
/// `stamp` — порядковый номер Вьюкова минус индекс слота: у нового ящика все поля
/// нулевые, и статический массив ящиков ложится в .bss, а не в образ.
#[repr(align(16))]
struct Slot {
    stamp: AtomicUsize,
    value: AtomicU64,
}

/// Почтовый ящик на `N` сообщений (N — степень двойки).
pub struct Mailbox<const N: usize> {
    slots: [Slot; N],
    /// Следующая позиция записи (её резервируют производители через CAS).
    tail: AtomicUsize,
    /// Следующая позиция чтения (её двигает единственный потребитель).
    head: AtomicUsize,
    /// Звонок уже отправлен и ещё не обработан.
    doorbell: AtomicBool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

impl<const N: usize> Default for Mailbox<N> {
    fn default() -> Self {
        Mailbox::new()
    }
}

impl<const N: usize> Mailbox<N> {
    pub const fn new() -> Mailbox<N> {
        assert!(N.is_power_of_two());
        Mailbox {
            slots: [const {
                Slot {
                    stamp: AtomicUsize::new(0),
                    value: AtomicU64::new(0),
                }
            }; N],
            tail: AtomicUsize::new(0),
            head: AtomicUsize::new(0),
            doorbell: AtomicBool::new(false),
        }
    }

    /// Порядковый номер слота по схеме Вьюкова (у нового ящика — индекс слота).
    fn seq(&self, i: usize) -> usize {
        self.slots[i].stamp.load(Ordering::Acquire).wrapping_add(i)
    }

    fn set_seq(&self, i: usize, seq: usize) {
        self.slots[i]
            .stamp
            .store(seq.wrapping_sub(i), Ordering::Release);
    }

    /// Положить сообщение (любое ЦП-ядро). `Full` — ящик переполнен.
    pub fn push(&self, value: u64) -> Result<(), Full> {
        let mut pos = self.tail.load(Ordering::Relaxed);
        loop {
            let i = pos % N;
            let dif = self.seq(i).wrapping_sub(pos) as isize;
            if dif == 0 {
                match self.tail.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        self.slots[i].value.store(value, Ordering::Relaxed);
                        self.set_seq(i, pos.wrapping_add(1));
                        return Ok(());
                    }
                    Err(current) => pos = current,
                }
            } else if dif < 0 {
                return Err(Full);
            } else {
                pos = self.tail.load(Ordering::Relaxed);
            }
        }
    }

    /// Забрать сообщение (только ЦП-ядро-владелец).
    pub fn pop(&self) -> Option<u64> {
        let pos = self.head.load(Ordering::Relaxed);
        let i = pos % N;
        if self.seq(i).wrapping_sub(pos.wrapping_add(1)) as isize != 0 {
            return None;
        }
        self.head.store(pos.wrapping_add(1), Ordering::Relaxed);
        let value = self.slots[i].value.load(Ordering::Relaxed);
        self.set_seq(i, pos.wrapping_add(N));
        Some(value)
    }

    /// Отправителю: нужен ли звонок (первым поставил флаг — звонит он, остальные — нет).
    pub fn ring(&self) -> bool {
        !self.doorbell.swap(true, Ordering::AcqRel)
    }

    /// Получателю: снять флаг звонка до разбора ящика — сообщение, положенное во время
    /// разбора, позвонит заново.
    pub fn answer(&self) {
        self.doorbell.store(false, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn fifo_and_capacity() {
        let m = Mailbox::<4>::new();
        assert_eq!(m.pop(), None);
        for v in 1..=4 {
            m.push(v).unwrap();
        }
        assert_eq!(m.push(5), Err(Full));
        assert_eq!((m.pop(), m.pop()), (Some(1), Some(2)));
        m.push(5).unwrap();
        m.push(6).unwrap();
        let rest: Vec<_> = std::iter::from_fn(|| m.pop()).collect();
        assert_eq!(rest, [3, 4, 5, 6]);
    }

    #[test]
    fn doorbell_coalesces() {
        let m = Mailbox::<8>::new();
        assert!(m.ring(), "первый отправитель звонит");
        assert!(!m.ring(), "пока звонок не обработан — тишина");
        m.answer();
        assert!(m.ring());
    }

    #[test]
    fn many_producers_one_consumer() {
        const PRODUCERS: u64 = 6;
        const EACH: u64 = 20_000;
        let m = Arc::new(Mailbox::<64>::new());
        let handles: Vec<_> = (0..PRODUCERS)
            .map(|p| {
                let m = Arc::clone(&m);
                std::thread::spawn(move || {
                    for i in 0..EACH {
                        let v = (p << 32) | i;
                        while m.push(v).is_err() {
                            std::hint::spin_loop();
                        }
                    }
                })
            })
            .collect();
        let mut next = vec![0u64; PRODUCERS as usize];
        let mut got = 0;
        while got < PRODUCERS * EACH {
            if let Some(v) = m.pop() {
                let (p, i) = ((v >> 32) as usize, v & 0xffff_ffff);
                assert_eq!(
                    i, next[p],
                    "порядок внутри производителя нарушен или сообщение потеряно"
                );
                next[p] += 1;
                got += 1;
            }
        }
        for h in handles {
            h.join().unwrap();
        }
        assert_eq!(m.pop(), None);
        assert!(next.iter().all(|&n| n == EACH));
    }
}
