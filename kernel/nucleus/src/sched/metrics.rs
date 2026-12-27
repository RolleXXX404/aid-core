// SPDX-License-Identifier: Apache-2.0
//! Время ЦП по границам исполнения. Пишет только владелец при закрытых IRQ.
//! Статистика ожиданий относится к потоку, которому вернули управление.
#![forbid(unsafe_code)]

use core::sync::atomic::{
    AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
    fence,
};

use crate::profile::{self, Kind};
use crate::{arch, kprintln, percore, smp, thread, timer};

#[derive(Clone, Copy)]
#[repr(usize)]
pub enum Phase {
    Kernel,
    User,
    Irq,
    Poll,
    Wfi,
}

const PHASES: usize = 5;

/// Доступ соседних ЦП только для отчёта. Внутри смены фазы все поля
/// атомарны, читатель проверяет сумму интервалов и обе границы.
#[repr(align(64))]
pub struct Cpu {
    origin: AtomicU64,
    stamp: AtomicU64,
    phase: AtomicU64,
    ticks: [AtomicU64; PHASES],
    masked_at: AtomicU64,
    injected_max: AtomicU64,
    masked_runs: AtomicU64,
    masked_over: AtomicU64,
    mask_limit: AtomicU64,
    test_pause: AtomicU64,
    test_masks: AtomicU64,
    other_max: AtomicU64,
    wait_ticks: AtomicU64,
    wake_ticks: AtomicU64,
    wake_max: AtomicU64,
    wakes: AtomicU64,
    queue_peak: AtomicU64,
    queue_depth: AtomicU64,
    queue_since: AtomicU64,
    queue_version: AtomicU64,
    queue_area: AtomicU64,
    idle_entries: AtomicU64,
}

fn maximum(field: &AtomicU64, value: u64) {
    if field.load(Relaxed) < value {
        field.store(value, Relaxed);
    }
}

impl Cpu {
    pub const fn new() -> Self {
        Self {
            origin: AtomicU64::new(0),
            stamp: AtomicU64::new(0),
            phase: AtomicU64::new(0),
            ticks: [const { AtomicU64::new(0) }; PHASES],
            masked_at: AtomicU64::new(0),
            injected_max: AtomicU64::new(0),
            masked_runs: AtomicU64::new(0),
            masked_over: AtomicU64::new(0),
            mask_limit: AtomicU64::new(0),
            test_pause: AtomicU64::new(0),
            test_masks: AtomicU64::new(0),
            other_max: AtomicU64::new(0),
            wait_ticks: AtomicU64::new(0),
            wake_ticks: AtomicU64::new(0),
            wake_max: AtomicU64::new(0),
            wakes: AtomicU64::new(0),
            queue_peak: AtomicU64::new(0),
            queue_depth: AtomicU64::new(0),
            queue_since: AtomicU64::new(0),
            queue_version: AtomicU64::new(0),
            queue_area: AtomicU64::new(0),
            idle_entries: AtomicU64::new(0),
        }
    }

    pub fn start(&self, now: u64) {
        if self.origin.load(Relaxed) == 0 {
            self.origin.store(now, Relaxed);
            // Счётчик имеет одну частоту на весь срок жизни ЦП.
            self.mask_limit.store(timer::clock().ticks(10_001), Relaxed);
            self.masked_at.store(now, Relaxed);
            self.queue_since.store(now, Relaxed);
            self.stamp.store(now, Release);
        }
    }

    /// Счётчик без ISB может оказаться на несколько тактов раньше
    /// предыдущей отметки. Границу назад не двигаем.
    #[inline(always)]
    fn change(&self, next: Phase, now: u64) -> u64 {
        self.transition(self.phase.load(Relaxed) as usize, next, now)
    }

    /// Предыдущая фаза известна при входе из EL0 и при возврате.
    /// Порядок публикации для параллельного снимка общий у всех фаз.
    #[inline(always)]
    fn transition(&self, prev: usize, next: Phase, now: u64) -> u64 {
        debug_assert_eq!(self.phase.load(Relaxed) as usize, prev);
        let start = self.stamp.load(Relaxed);
        if start == 0 {
            return 0;
        }
        let elapsed = now.saturating_sub(start);
        percore::add(&self.ticks[prev], elapsed);
        self.phase.store(next as u64, Release);
        self.stamp.store(start + elapsed, Release);
        elapsed
    }

    pub fn irq_ticks(&self, now: u64) -> u64 {
        let done = self.ticks[Phase::Irq as usize].load(Relaxed);
        if self.phase.load(Relaxed) == Phase::Irq as u64 {
            done.saturating_add(now.saturating_sub(self.stamp.load(Relaxed)))
        } else {
            done
        }
    }

    /// Время под маской во время самой работы. Ожидание WFI завершает
    /// интервал отдельно: процессор на IRQ просыпается даже с маской.
    #[inline(always)]
    fn finish_mask(&self, now: u64) {
        let start = self.masked_at.load(Relaxed);
        if start == 0 {
            return;
        }
        let duration = now.saturating_sub(start);
        profile::ticks(Kind::Masked, duration);
        // Заказанные паузы входят и в максимум, и в гистограмму.
        // Для разбора хвоста отдельно показываем прочие интервалы.
        if self.test_pause.load(Relaxed) != 0 {
            self.test_pause.store(0, Relaxed);
            percore::bump(&self.test_masks);
            maximum(&self.injected_max, duration);
        } else {
            maximum(&self.other_max, duration);
        }
        percore::bump(&self.masked_runs);
        if duration >= self.mask_limit.load(Relaxed) {
            percore::bump(&self.masked_over);
        }
        self.masked_at.store(0, Relaxed);
    }

    pub fn queue(&self, depth: usize, now: u64) {
        let depth = depth as u64;
        let old = self.queue_depth.load(Relaxed);
        if old == depth {
            return;
        }
        let version = self.queue_version.load(Relaxed);
        self.queue_version.store(version.wrapping_add(1), Relaxed);
        fence(Release);
        let start = self.queue_since.load(Relaxed);
        if start != 0 {
            let area = old.saturating_mul(now.saturating_sub(start));
            self.queue_area
                .store(self.queue_area.load(Relaxed).saturating_add(area), Relaxed);
        }
        self.queue_depth.store(depth, Relaxed);
        self.queue_since.store(now, Relaxed);
        maximum(&self.queue_peak, depth);
        self.queue_version.store(version.wrapping_add(2), Release);
    }

    pub fn idle(&self) {
        percore::bump(&self.idle_entries);
    }

    #[inline(always)]
    fn woke(&self, t: &thread::Tcb, now: u64) {
        let ready = t.ready_at.load(Relaxed);
        if ready == 0 {
            return;
        }
        t.ready_at.store(0, Relaxed);
        let blocked = t.wait_at.load(Relaxed);
        if blocked != 0 {
            percore::add(&self.wait_ticks, ready.saturating_sub(blocked));
            t.wait_at.store(0, Relaxed);
        }
        let delay = now.saturating_sub(ready);
        profile::ticks(Kind::Wake, delay);
        percore::bump(&self.wakes);
        percore::add(&self.wake_ticks, delay);
        maximum(&self.wake_max, delay);
    }

    /// Отчёт может читать соседнее активное ЦП. Неполный снимок
    /// отбрасываем; повтор ограничен и ни у кого не берёт блокировку.
    fn snapshot(&self) -> Option<([u64; PHASES], u64, u64, u64)> {
        for _ in 0..16 {
            let start = self.stamp.load(Acquire);
            let version = self.queue_version.load(Acquire);
            if version & 1 != 0 {
                continue;
            }
            let origin = self.origin.load(Relaxed);
            if origin == 0 {
                return None;
            }
            let phase = self.phase.load(Acquire) as usize;
            let mut ticks = core::array::from_fn(|i| self.ticks[i].load(Relaxed));
            let since = self.queue_since.load(Relaxed);
            let depth = self.queue_depth.load(Relaxed);
            let area = self.queue_area.load(Relaxed);
            let now = arch::counter().max(start);
            fence(Acquire);
            if start == self.stamp.load(Relaxed)
                && phase == self.phase.load(Relaxed) as usize
                && version == self.queue_version.load(Relaxed)
                && ticks.iter().copied().fold(0u64, u64::saturating_add)
                    == start.saturating_sub(origin)
            {
                ticks[phase] += now - start;
                let area = area.saturating_add(depth.saturating_mul(now.saturating_sub(since)));
                return Some((ticks, now - origin, area, depth));
            }
        }
        None
    }
}

/// Время и номер вошедшего потока берём здесь, до разбора вызова.
/// Единственный писатель running — планировщик на этом ЦП.
#[inline(always)]
pub fn from_user(here: percore::Here, frame: *mut arch::TrapFrame) -> super::Entered {
    let c = here.core();
    let now = arch::counter_relaxed();
    let elapsed = c.runtime.transition(Phase::User as usize, Phase::Kernel, now);
    c.runtime.masked_at.store(now, Relaxed);
    // running хранит номер плюс один. Ноль превращается в заведомо
    // недопустимый номер, который отвергает thread::get.
    let tid = c.running.load(Relaxed).wrapping_sub(1);
    let t = thread::get(tid).expect("вход из EL0 без текущего потока");
    assert!(t.frame_ptr() == frame, "чужой кадр при входе из EL0");
    debug_assert_eq!(here.data().sched.borrow_masked(here).current, Some(tid));
    percore::add(&t.cpu_ticks, elapsed);
    super::Entered { here, tid, frame }
}

/// Выбранный кадр, включая прямую передачу IPC и запуск после WFI.
#[inline(always)]
pub(super) fn to_user(here: percore::Here, t: &thread::Tcb, selected_at: u64) {
    let c = here.core();
    let now = if selected_at == 0 { arch::counter_relaxed() } else { selected_at };
    c.runtime.woke(t, now);
    c.runtime.finish_mask(now);
    c.runtime.transition(Phase::Kernel as usize, Phase::User, now);
}

pub fn irq(handle: impl FnOnce()) {
    let c = percore::current();
    let start = arch::counter_relaxed();
    if let Some(c) = c {
        c.runtime.change(Phase::Irq, start);
    }
    handle();
    if let Some(c) = c {
        let now = arch::counter_relaxed();
        let elapsed = c.runtime.change(Phase::Kernel, now);
        profile::ticks(Kind::Irq, elapsed);
        // Для IRQ в окне простоя отрезок начался с самого входа.
        if c.runtime.masked_at.load(Relaxed) == 0 && c.runtime.origin.load(Relaxed) != 0 {
            c.runtime.masked_at.store(start, Relaxed);
            c.runtime.finish_mask(now);
        }
    }
}

pub fn poll(core: usize, work: impl FnOnce() -> bool) -> bool {
    let Some(c) = percore::get(core) else {
        return false;
    };
    c.runtime.change(Phase::Poll, arch::counter_relaxed());
    let busy = work();
    c.runtime.change(Phase::Kernel, arch::counter_relaxed());
    busy
}

pub fn sleep() {
    let c = percore::current();
    if let Some(c) = c {
        let now = arch::counter_relaxed();
        c.runtime.finish_mask(now);
        c.runtime.change(Phase::Wfi, now);
    }
    arch::wfi();
    if let Some(c) = c {
        let elapsed = c.runtime.change(Phase::Kernel, arch::counter_relaxed());
        percore::bump(&c.wakeups);
        percore::add(&c.idle_ticks, elapsed);
    }
}

pub fn irq_window() {
    let c = percore::current();
    if let Some(c) = c {
        c.runtime.finish_mask(arch::counter_relaxed());
    }
    arch::irq_enable();
    arch::irq_disable();
    if let Some(c) = c {
        c.runtime.masked_at.store(arch::counter_relaxed(), Relaxed);
    }
}

pub fn report() {
    let profiled = profile::stop();
    let clock = timer::clock();
    for core in 0..smp::table().count {
        let Some(c) = percore::get(core).filter(|c| c.online.load(Relaxed) != 0) else {
            continue;
        };
        let r = &c.runtime;
        let Some((ticks, total, area, depth)) = r.snapshot() else {
            kprintln!("@aid:runtime core={core} status=unavailable");
            continue;
        };
        let [kernel, user, irq, poll, wfi] = ticks.map(|n| clock.ns(n));
        let elapsed = clock.ns(total);
        let busy = total.saturating_sub(ticks[Phase::Wfi as usize]);
        let ratio = |n: u64| u128::from(n) * 1000 / u128::from(total.max(1));
        let ns = |field: &AtomicU64| clock.ns(field.load(Relaxed));
        kprintln!(
            "@aid:runtime core={core} status=ok elapsed_ns={elapsed} user_ns={user} kernel_ns={kernel} irq_ns={irq} poll_ns={poll} wfi_ns={wfi} busy_permille={} switches={} direct={} idle_entries={}",
            ratio(busy),
            c.switches.load(Relaxed) + c.ipc_fast.load(Relaxed),
            c.ipc_fast.load(Relaxed),
            r.idle_entries.load(Relaxed)
        );
        let other_max = ns(&r.other_max);
        kprintln!(
            "@aid:latency core={core} runnable={depth} runnable_peak={} runnable_milli={} wakes={} wait_ns={} wake_ns={} wake_max_ns={} masked={} masked_max_ns={} masked_over_10us={} masked_injected={} masked_other_max_ns={}",
            r.queue_peak.load(Relaxed),
            ratio(area),
            r.wakes.load(Relaxed),
            ns(&r.wait_ticks),
            ns(&r.wake_ticks),
            ns(&r.wake_max),
            r.masked_runs.load(Relaxed),
            other_max.max(ns(&r.injected_max)),
            r.masked_over.load(Relaxed),
            r.test_masks.load(Relaxed),
            other_max
        );
    }
    if profiled {
        profile::report();
    }
}

/// Пауза, которую запросил тест, уже началась с закрытыми IRQ.
pub fn test_pause() {
    if let Some(c) = percore::current() {
        c.runtime.test_pause.store(1, Relaxed);
    }
}
