// SPDX-License-Identifier: Apache-2.0
//! Одноразовый барьер теста вытеснения. Рабочие не уступают ЦП.
//! Достижение нужного числа участников и отказ по сроку упорядочены
//! одной атомарной переменной, поэтому у всех один исход.

#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const FAILED: u32 = 1 << 31;
/// Срок от запуска последнего потока. Под TCG запуск всех ЦП сам по себе долгий.
pub const TIMEOUT_NS: u64 = 5_000_000_000;

/// Установка UCB и проверка слова WAIT_ADDR требуют блокировки регионов
/// процесса. Под TCG десятки конкурентов могут вытеснить владельца
/// блокировки, пока остальные занимают все ЦП хоста активным ожиданием.
/// До общего старта рабочий блокируется только на START_WORK.
pub fn start_workers(
    handles: &[u64],
    mut start: impl FnMut(u64) -> bool,
    mut wait_blocked: impl FnMut(u64) -> bool,
) -> usize {
    const BATCH: usize = 4;
    let mut started = 0;
    for batch in handles.chunks(BATCH) {
        for &h in batch {
            if !start(h) {
                return started;
            }
            started += 1;
        }
        // Последняя группа готовится уже в пределах срока барьера.
        // При отказе возвращаем неполный счётчик для проверки в init.
        if started < handles.len() && !batch.iter().copied().all(&mut wait_blocked) {
            break;
        }
    }
    started
}

pub struct Barrier {
    state: AtomicU32,
    started: AtomicU64,
    reading: AtomicBool,
    missed_at: AtomicU32,
}

impl Barrier {
    pub const fn new() -> Self {
        Self {
            state: AtomicU32::new(0),
            started: AtomicU64::new(0),
            reading: AtomicBool::new(false),
            missed_at: AtomicU32::new(0),
        }
    }

    /// Вызывает только init после последнего THREAD_START.
    pub fn started(&self, now: u64) {
        self.started.store(now.max(1), Ordering::Release);
    }

    /// Реальное число пришедших, включая опоздавших.
    pub fn count(&self) -> u32 {
        self.state.load(Ordering::Acquire) & !FAILED
    }

    /// Сколько потоков успело прийти к моменту отказа. Ноль при успехе.
    pub fn missed_at(&self) -> u32 {
        self.missed_at.load(Ordering::Acquire)
    }

    /// Каждый рабочий отмечается ровно один раз, даже после отказа.
    pub fn wait(&self, expected: u32, now: impl Fn() -> u64, late: impl FnOnce()) -> bool {
        debug_assert!(expected > 0 && expected < FAILED);
        if self.state.fetch_add(1, Ordering::AcqRel) & FAILED != 0 {
            late();
            return false;
        }
        let mut spins = 0u32;
        loop {
            let state = self.state.load(Ordering::Acquire);
            if state >= expected {
                return state & FAILED == 0;
            }
            spins = spins.wrapping_add(1);
            if spins.is_multiple_of(4096) {
                self.sample(expected, &now);
            }
            core::hint::spin_loop();
        }
    }

    fn sample(&self, expected: u32, now: impl FnOnce() -> u64) {
        // CLOCK_READ проверяет дескриптор под блокировкой общей CSpace.
        // Остальные рабочие продолжают проверять барьер, не вставая
        // в очередь к часам и не дожидаясь читающего.
        let since = self.started.load(Ordering::Acquire);
        if since == 0
            || self.reading.load(Ordering::Relaxed)
            || self
                .reading
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        // Последний рабочий мог прийти, пока читающий был вытеснен
        // внутри CLOCK_READ. После открытия барьера отказ уже невозможен.
        if now().saturating_sub(since) > TIMEOUT_NS {
            let mut count = self.state.load(Ordering::Acquire);
            while count < expected {
                match self.state.compare_exchange(
                    count,
                    count | FAILED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        self.missed_at.store(count, Ordering::Release);
                        break;
                    }
                    Err(current) => count = current,
                }
            }
        }
        self.reading.store(false, Ordering::Release);
    }
}
