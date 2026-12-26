// SPDX-License-Identifier: Apache-2.0
//! Поэтапное снятие регионов после ухода последнего потока (ADR 112).
//! Владелец работы остаётся на ЦП-ядре, на котором начался разбор.
//! Собственная ссылка процесса удерживает его слот до publish_dead.
#![forbid(unsafe_code)]

use super::{MAX_PROCESSES, finish_aspace};
use crate::lock::SpinLock;
use crate::{arch, percore, timer, vm};
use aid_time::TimerId;
use core::sync::atomic::{AtomicU64, Ordering};

struct Owned {
    memory: vm::Reclaim,
    code: i64,
    closed: usize,
}

const _: () = assert!(MAX_PROCESSES <= u32::BITS as usize);
static JOBS: [SpinLock<Option<Owned>>; MAX_PROCESSES] =
    [const { SpinLock::new(None) }; MAX_PROCESSES];

/// Только домашнее ядро. Код возврата в EL0 открывает IRQ лишь
/// после возврата заёма очереди и сохранения позиции разбора.
pub struct Queue {
    pending: u32,
    cursor: u32,
    wake: Option<TimerId>,
}

impl Queue {
    pub const fn new() -> Self {
        Self {
            pending: 0,
            cursor: 0,
            wake: None,
        }
    }

    fn next(&mut self) -> Option<usize> {
        if self.pending == 0 {
            return None;
        }
        let offset = self.pending.rotate_right(self.cursor).trailing_zeros();
        let pid = (self.cursor + offset) % u32::BITS;
        self.cursor = (pid + 1) % u32::BITS;
        Some(pid as usize)
    }
}

static STARTED: AtomicU64 = AtomicU64::new(0);
static COMPLETED: AtomicU64 = AtomicU64::new(0);
static STEPS: AtomicU64 = AtomicU64::new(0);
static WINDOWS: AtomicU64 = AtomicU64::new(0);
static PEAK_NS: AtomicU64 = AtomicU64::new(0);
static LATE: AtomicU64 = AtomicU64::new(0);
static RETURNS: AtomicU64 = AtomicU64::new(0);
static ARMED: AtomicU64 = AtomicU64::new(0);
static FIRED: AtomicU64 = AtomicU64::new(0);
static CANCELLED: AtomicU64 = AtomicU64::new(0);

pub(super) fn defer(memory: vm::Reclaim, code: i64, closed: usize) {
    let pid = memory.pid() as usize;
    let old = JOBS[pid].lock().replace(Owned {
        memory,
        code,
        closed,
    });
    assert!(old.is_none(), "разбор процесса уже поставлен");
    STARTED.fetch_add(1, Ordering::Relaxed);
    percore::data().cleanup.with(|q| {
        assert_eq!(q.pending & (1 << pid), 0);
        q.pending |= 1 << pid;
    });
}

fn wake(id: TimerId, _: u64) {
    percore::data().cleanup.with(|q| {
        assert_eq!(q.wake.take(), Some(id));
    });
    FIRED.fetch_add(1, Ordering::Relaxed);
}

/// Если единственный оставшийся поток занят вычислениями, он может
/// не делать системных вызовов. Однократный таймер обеспечивает новый
/// вход в планировщик. При исчерпании очереди продолжаем снятие сами.
pub fn before_return() -> bool {
    debug_assert!(arch::irqs_masked());
    let ready = percore::data().cleanup.with(|q| {
        assert_ne!(q.pending, 0);
        if q.wake.is_none() {
            // Срок нужен лишь на случай, когда текущий поток не
            // обращается к ядру. Дадим ему выполнить работу после ERET.
            let Some(id) = timer::add(1_000_000, 0, 0, wake) else {
                return false;
            };
            q.wake = Some(id);
            ARMED.fetch_add(1, Ordering::Relaxed);
        }
        true
    });
    if ready {
        RETURNS.fetch_add(1, Ordering::Relaxed);
    }
    ready
}

/// Точка без заёмов планировщика и ссылок на кадры потоков. За один
/// круг не более одного шага для одного процесса. Результат — нужна
/// ли ещё работа до перехода в WFI или возврата без таймера в EL0.
#[inline]
pub fn service() -> bool {
    let here = percore::here().expect("нет номера ЦП");
    let queue = &percore::data_of(here.index())
        .expect("нет данных ЦП")
        .cleanup;
    let pid = queue.borrow_masked(here).next();
    pid.is_some_and(step)
}

#[inline(never)]
fn step(pid: usize) -> bool {
    let start = timer::now_ns();
    let mut job = JOBS[pid]
        .lock()
        .take()
        .expect("нет работы разбора процесса");
    assert_eq!(job.memory.pid() as usize, pid);
    STEPS.fetch_add(1, Ordering::Relaxed);
    let done = job.memory.advance();
    let elapsed = timer::now_ns().saturating_sub(start);
    crate::profile::elapsed(crate::profile::Kind::Reap, elapsed);
    PEAK_NS.fetch_max(elapsed, Ordering::Relaxed);
    if elapsed > vm::work::TARGET_NS {
        LATE.fetch_add(1, Ordering::Relaxed);
    }
    let more = if done {
        let more = percore::data().cleanup.with(|q| {
            q.pending &= !(1 << pid);
            if q.pending == 0
                && let Some(id) = q.wake.take()
            {
                assert!(timer::cancel(id));
                CANCELLED.fetch_add(1, Ordering::Relaxed);
            }
            q.pending != 0
        });
        // Слот работы уже свободен. После публикации смерти номер
        // процесса может немедленно достаться другому ЦП-ядру.
        COMPLETED.fetch_add(1, Ordering::Relaxed);
        finish_aspace(job.memory.finish(), job.code, job.closed, true);
        more
    } else {
        let old = JOBS[pid].lock().replace(job);
        assert!(old.is_none());
        true
    };
    if more {
        WINDOWS.fetch_add(1, Ordering::Relaxed);
        crate::sched::metrics::irq_window();
    }
    crate::user::deferred_work();
    more
}

pub fn report() {
    let n = |v: &AtomicU64| v.load(Ordering::Acquire);
    crate::kprintln!(
        "@aid:vm-reap started={} completed={} steps={} windows={} peak_ns={} over_10us={} returns={} armed={} fired={} cancelled={}",
        n(&STARTED),
        n(&COMPLETED),
        n(&STEPS),
        n(&WINDOWS),
        n(&PEAK_NS),
        n(&LATE),
        n(&RETURNS),
        n(&ARMED),
        n(&FIRED),
        n(&CANCELLED)
    );
}
