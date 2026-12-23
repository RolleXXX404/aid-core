// SPDX-License-Identifier: Apache-2.0
//! Учёт обращений к кадру ожидающего потока. Подсчёт начинается
//! до попытки забрать ожидание. Завершение закрывает вход. Кто
//! последним довёл состояние до нуля, тот и передаёт поток на разбор.
//! Состояния одного запуска не переоткрываются до окончания разбора.
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU32, Ordering};

const OPEN: u32 = 1 << 31;
const COUNT: u32 = OPEN - 1;

pub struct Claims(AtomicU32);

impl Claims {
    /// Ноль также подходит для ещё не использованного слота TCB.
    pub const fn closed() -> Self {
        Self(AtomicU32::new(0))
    }

    /// Запускающий поток единолично владеет новым слотом.
    pub fn open(&self) {
        assert!(
            self.0
                .compare_exchange(0, OPEN, Ordering::Release, Ordering::Relaxed)
                .is_ok()
        );
    }

    /// После успеха вызывающему принадлежит один выход (`leave`).
    /// Сравнение идёт по целому слову. Между проверкой входа и
    /// увеличением счётчика невозможно пропустить закрытие.
    #[must_use]
    pub fn enter(&self) -> bool {
        let mut v = self.0.load(Ordering::Relaxed);
        loop {
            if v & OPEN == 0 || v == u32::MAX {
                return false;
            }
            match self
                .0
                .compare_exchange_weak(v, v + 1, Ordering::Acquire, Ordering::Relaxed)
            {
                Ok(_) => return true,
                Err(now) => v = now,
            }
        }
    }

    /// Закрыть вход однократно. `true` означает, что обращений
    /// не осталось и завершить разбор должен сам вызывающий.
    #[must_use]
    pub fn close(&self) -> bool {
        let old = self.0.fetch_and(COUNT, Ordering::AcqRel);
        assert!(old & OPEN != 0);
        old == OPEN
    }

    /// Вернуть одно обращение. Если вход уже закрыт, последнему
    /// участнику (`true`) передаётся обязанность закончить разбор.
    #[must_use]
    pub fn leave(&self) -> bool {
        let old = self.0.fetch_sub(1, Ordering::AcqRel);
        assert!(old & COUNT != 0);
        old == 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::Barrier, thread};

    #[test]
    fn only_the_last_participant_completes_retirement() {
        let c = Claims::closed();
        assert!(!c.enter());
        c.open();
        assert!(c.enter());
        assert!(c.enter());
        assert!(!c.close());
        assert!(!c.enter());
        assert!(!c.leave());
        assert!(c.leave());
        assert!(!c.enter());
        c.open();
        assert!(c.enter());
        assert!(!c.leave());
        assert!(c.close());
    }

    #[test]
    fn completion_sees_all_prior_writes_and_never_runs_twice() {
        const CPUS: usize = 4;
        let gate = Claims::closed();
        for _ in 0..32 {
            let start = Barrier::new(CPUS + 1);
            let marks = AtomicU32::new(0);
            let completions = AtomicU32::new(0);
            // Одна пара уже работает с кадром, другая пытается войти
            // одновременно с закрытием. Завершающий видит все записи
            // вошедших, даже если его выбрал последний leave.
            let snapshot = AtomicU32::new(0);
            let finish = || {
                snapshot.store(marks.load(Ordering::Relaxed), Ordering::Relaxed);
                completions.fetch_add(1, Ordering::Relaxed);
            };
            gate.open();
            for _ in 0..CPUS / 2 {
                assert!(gate.enter());
            }
            thread::scope(|scope| {
                for cpu in 0..CPUS {
                    let (start, gate, marks, finish) = (&start, &gate, &marks, &finish);
                    scope.spawn(move || {
                        start.wait();
                        if cpu < CPUS / 2 || gate.enter() {
                            marks.fetch_or(1 << cpu, Ordering::Relaxed);
                            if gate.leave() {
                                finish();
                            }
                        }
                    });
                }
                start.wait();
                if gate.close() {
                    finish();
                }
            });
            assert!(!gate.enter());
            assert_eq!(completions.load(Ordering::Relaxed), 1);
            let seen = snapshot.load(Ordering::Relaxed);
            assert_eq!(seen & 3, 3);
            assert_eq!(seen, marks.load(Ordering::Relaxed));
        }
    }
}
