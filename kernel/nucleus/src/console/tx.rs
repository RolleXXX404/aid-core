// SPDX-License-Identifier: Apache-2.0
//! PL011 после самопроверок. Готовый FIFO получает байт сразу.
//! Если места нет, остаток передаёт одноразовый таймер. Прерывания
//! UART и регистры приёмника остаются у драйвера EL0.
#![forbid(unsafe_code)]
use super::{DEAD_AFTER, PL011_BASE, STALLS};
use crate::{lock::SpinLock, timer};
use aid_sync::transmit::Queue;
use core::sync::atomic::{AtomicBool, Ordering};

const BYTES: usize = 128 << 10;
const RESERVE: usize = BYTES / 4;
const RETRY_NS: u64 = 500_000;
const LIMIT: usize = 64;
// При непрерывном отсутствии места — тот же порядок времени,
// что 8 последовательных таймаутов по 2 мс на раннем пути.
const MAX_MISSES: u32 = 32;

struct Tx {
    pending: Queue<BYTES>,
    armed: bool,
    misses: u32,
    synchronous: u64,
    callbacks: u64,
    from_timer: u64,
    forced: u8,
}
static TX: SpinLock<Tx> = SpinLock::new(Tx {
    pending: Queue::new(),
    armed: false,
    misses: 0,
    synchronous: 0,
    callbacks: 0,
    from_timer: 0,
    forced: 0,
});
static ACTIVE: AtomicBool = AtomicBool::new(false);
static PRESSURE: AtomicBool = AtomicBool::new(false);

/// Переход на отложенный вывод допускается, когда у всех готовых
/// ЦП-ядер уже есть таймеры. До MMU используются только load/store.
pub(super) fn start() {
    if PL011_BASE.load(Ordering::Relaxed) == 0 || STALLS.load(Ordering::Relaxed) >= DEAD_AFTER {
        return;
    }
    if cfg!(debug_assertions)
        && crate::bootargs::cmdline()
            .split_ascii_whitespace()
            .any(|a| a == "aid.tx_test=busy")
    {
        TX.lock().forced = 2;
    }
    ACTIVE.store(true, Ordering::Release);
}

pub(super) fn busy() -> bool {
    PRESSURE.load(Ordering::Acquire) && ACTIVE.load(Ordering::Acquire)
}

impl Tx {
    fn put(&mut self, base: usize, b: u8) {
        if self.pending.pending() == 0 && self.forced == 0 && super::try_putc(base, b) {
            return;
        }
        // Запас отведён для строк ядра. При исчерпании даже запаса платим
        // за один старейший байт, не обгоняя принятые ранее строки.
        if self.pending.free() == 0 {
            self.synchronous = self.synchronous.saturating_add(1);
            self.flush(base, 1);
        }
        let queued = self.pending.push(&[b]);
        debug_assert!(queued);
    }

    fn flush(&mut self, base: usize, n: usize) {
        self.pending.drain(n, |b| {
            super::putc(base, b);
            true
        });
    }

    fn schedule(&mut self, base: usize) {
        if self.pending.pending() != 0 && !self.armed {
            // На всю систему один активный повтор. Класс Console имеет
            // отдельный резерв, как таймер среза у планировщика.
            self.armed =
                timer::add_class(timer::Class::Console, RETRY_NS, 0, 0, drain, 0).is_some();
            if !self.armed {
                // Даже при отказе постановки не оставляем очередь без
                // пробуждения. Ранний путь ограничен по времени.
                self.synchronous = self
                    .synchronous
                    .saturating_add(self.pending.pending() as u64);
                self.flush(base, BYTES);
            }
        }
        PRESSURE.store(self.pending.free() < RESERVE, Ordering::Release);
    }
}

/// Все источники, в том числе вставки Guard, проходят одну очередь.
pub(super) fn send(base: usize, bytes: &[u8], crlf: bool) {
    if !ACTIVE.load(Ordering::Acquire) {
        if super::can_write() {
            for &b in bytes {
                if crlf && b == b'\n' {
                    super::putc(base, b'\r');
                }
                super::putc(base, b);
            }
        }
        return;
    }
    let mut tx = TX.lock();
    if !ACTIVE.load(Ordering::Acquire) || STALLS.load(Ordering::Relaxed) >= DEAD_AFTER {
        return;
    }
    for &b in bytes {
        if crlf && b == b'\n' {
            tx.put(base, b'\r');
        }
        tx.put(base, b);
    }
    tx.schedule(base);
}

fn drain(_: aid_time::TimerId, _: u64) {
    if !ACTIVE.load(Ordering::Acquire) {
        return;
    }
    let base = PL011_BASE.load(Ordering::Relaxed);
    let mut tx = TX.lock();
    tx.armed = false;
    if !ACTIVE.load(Ordering::Acquire) || tx.pending.pending() == 0 {
        return;
    }
    tx.callbacks = tx.callbacks.saturating_add(1);
    let n = if tx.forced != 0 {
        tx.forced -= 1;
        0
    } else {
        tx.pending.drain(LIMIT, |b| super::try_putc(base, b))
    };
    tx.from_timer = tx.from_timer.saturating_add(n as u64);
    tx.misses = if n == 0 { tx.misses + 1 } else { 0 };
    if tx.misses >= MAX_MISSES || STALLS.load(Ordering::Relaxed) >= DEAD_AFTER {
        STALLS.store(DEAD_AFTER, Ordering::Relaxed);
        ACTIVE.store(false, Ordering::Release);
        let lost = tx.pending.pending();
        drop(tx);
        crate::kprintln!("@aid:uart-tx mode=stalled pending={lost}");
        return;
    }
    tx.schedule(base);
}

/// Перед отчётом и выключением таймер уже может не прийти. При
/// панике внутри самой печати никогда не ждём брошенную блокировку.
pub(super) fn finish() {
    if !ACTIVE.load(Ordering::Acquire) {
        return;
    }
    ACTIVE.store(false, Ordering::Release);
    let base = PL011_BASE.load(Ordering::Relaxed);
    // У другого ЦП-ядра могла остаться короткая передача в FIFO.
    // При обычном завершении дочитываем её хвост. При аварийном
    // выходе попытки ограничены временем и числом итераций.
    let deadline = crate::arch::counter().saturating_add(crate::arch::counter_freq() / 500);
    for i in 0..super::SPIN_MAX {
        let Some(mut t) = TX.try_lock() else {
            if i >= super::SPIN_MIN && crate::arch::counter() >= deadline {
                break;
            }
            core::hint::spin_loop();
            continue;
        };
        t.flush(base, BYTES);
        let (callbacks, bytes, synchronous) = (t.callbacks, t.from_timer, t.synchronous);
        drop(t);
        if callbacks != 0 || synchronous != 0 {
            let mode = if bytes == 0 { "sync" } else { "timer" };
            crate::kprintln!(
                "@aid:uart-tx mode={mode} callbacks={callbacks} deferred={bytes} fallback={synchronous}"
            );
        }
        return;
    }
    crate::kprintln!("@aid:uart-tx mode=busy");
}
