// SPDX-License-Identifier: Apache-2.0
//! Итог загрузки. Сначала снять показания всех ЦП, затем печатать.
#![forbid(unsafe_code)]

use core::sync::atomic::{
    Ordering::{Acquire, Relaxed, SeqCst},
    compiler_fence, fence,
};

use super::{PHASES, Phase};
use crate::{arch, kprintln, percore, profile, racy::InitCell, smp, timer};

struct Reading {
    at: u64,
    ticks: [u64; PHASES],
    total: u64,
    area: u64,
    depth: u64,
    peak: u64,
    switches: u64,
    direct: u64,
    idle: u64,
    wakes: u64,
    wait: u64,
    wake: u64,
    wake_max: u64,
    masked: u64,
    over: u64,
    injected: u64,
    injected_max: u64,
    other_max: u64,
}

/// Отдельно от горячих данных ЦП и от стека: до 128 записей.
/// Заполняется один раз при завершении через выход init или POWER.
static ROWS: [InitCell<Reading>; smp::MAX_CORES] = [const { InitCell::new() }; smp::MAX_CORES];

/// ЦП ещё может исполнять код. Повторяем неполный снимок без
/// блокировок. Все поля обеих строк читаем между теми же границами.
fn snapshot(c: &percore::PerCore) -> Option<Reading> {
    let r = &c.runtime;
    for _ in 0..16 {
        let start = r.stamp.load(Acquire);
        let version = r.queue_version.load(Acquire);
        if version & 1 != 0 {
            continue;
        }
        let origin = r.origin.load(Relaxed);
        if origin == 0 || start < origin {
            return None;
        }
        let phase = r.phase.load(Acquire) as usize;
        let since = r.queue_since.load(Relaxed);
        let (switches, direct) = c.switch_counts();
        let mut row = Reading {
            at: 0,
            ticks: core::array::from_fn(|i| r.ticks[i].load(Relaxed)),
            total: 0,
            area: r.queue_area.load(Relaxed),
            depth: r.queue_depth.load(Relaxed),
            peak: r.queue_peak.load(Relaxed),
            switches,
            direct,
            idle: r.idle_entries.load(Relaxed),
            wakes: r.wakes.load(Relaxed),
            wait: r.wait_ticks.load(Relaxed),
            wake: r.wake_ticks.load(Relaxed),
            wake_max: r.wake_max.load(Relaxed),
            masked: r.masked_runs.load(Relaxed),
            over: r.masked_over.load(Relaxed),
            injected: r.test_masks.load(Relaxed),
            injected_max: r.injected_max.load(Relaxed),
            other_max: r.other_max.load(Relaxed),
        };
        compiler_fence(SeqCst);
        row.at = arch::counter();
        fence(Acquire);
        if start == r.stamp.load(Relaxed)
            && phase == r.phase.load(Relaxed) as usize
            && version == r.queue_version.load(Relaxed)
            && row.ticks.iter().copied().fold(0u64, u64::saturating_add) == start - origin
            && row.depth <= row.peak
            && row.wake_max <= row.wake
            && row.over <= row.masked
            && row.injected <= row.masked
        {
            let now = row.at.max(start);
            row.ticks[phase] += now - start;
            row.total = now - origin;
            row.area = row
                .area
                .saturating_add(row.depth.saturating_mul(now.saturating_sub(since)));
            return Some(row);
        }
    }
    None
}

impl Reading {
    fn print(&self, core: usize, begin: u64) {
        let clock = timer::clock();
        let [kernel, user, irq, poll, wfi] = self.ticks.map(|n| clock.ns(n));
        let elapsed = clock.ns(self.total);
        let busy = self.total.saturating_sub(self.ticks[Phase::Wfi as usize]);
        let ratio = |n: u64| u128::from(n) * 1000 / u128::from(self.total.max(1));
        kprintln!(
            "@aid:runtime core={core} status=ok elapsed_ns={elapsed} user_ns={user} kernel_ns={kernel} irq_ns={irq} poll_ns={poll} wfi_ns={wfi} busy_permille={} switches={} direct={} idle_entries={} offset_ns={}",
            ratio(busy),
            self.switches,
            self.direct,
            self.idle,
            clock.ns(self.at.saturating_sub(begin))
        );
        kprintln!(
            "@aid:latency core={core} runnable={} runnable_peak={} runnable_milli={} wakes={} wait_ns={} wake_ns={} wake_max_ns={} masked={} masked_max_ns={} masked_over_10us={} masked_injected={} masked_other_max_ns={}",
            self.depth,
            self.peak,
            ratio(self.area),
            self.wakes,
            clock.ns(self.wait),
            clock.ns(self.wake),
            clock.ns(self.wake_max),
            self.masked,
            clock.ns(self.other_max.max(self.injected_max)),
            self.over,
            self.injected,
            clock.ns(self.other_max)
        );
    }
}

#[derive(Clone, Copy)]
enum State {
    Offline,
    Unavailable,
    Ready,
}

pub fn report() {
    let profiled = profile::stop();
    let mut states = [State::Offline; smp::MAX_CORES];
    let mut cores = 0;
    let begin = arch::counter();
    compiler_fence(SeqCst);
    for (core, state) in states.iter_mut().enumerate().take(smp::table().count) {
        let Some(c) = percore::get(core).filter(|c| c.online.load(Acquire) != 0) else {
            continue;
        };
        cores += 1;
        *state = if snapshot(c).is_some_and(|v| ROWS[core].set(v).is_ok()) {
            State::Ready
        } else {
            State::Unavailable
        };
    }
    compiler_fence(SeqCst);
    let span = timer::clock().ns(arch::counter().saturating_sub(begin));
    kprintln!("@aid:runtime-window cores={cores} span_ns={span}");
    for (core, state) in states.iter().enumerate() {
        if matches!(state, State::Offline) {
            continue;
        }
        if matches!(state, State::Ready)
            && let Some(row) = ROWS[core].get()
        {
            row.print(core, begin);
        } else {
            kprintln!("@aid:runtime core={core} status=unavailable");
        }
    }
    if profiled {
        profile::report();
    }
}
