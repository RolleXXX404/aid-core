// SPDX-License-Identifier: Apache-2.0
//! Дополнительные измерения `aid.profile=1`. Записи без блокировок
//! и RMW, только со своего ЦП при замаскированных IRQ.
#![forbid(unsafe_code)]

use crate::{arch, kprintln, percore, smp, timer};
use aid_time::histogram::{BINS, Histogram, bucket};
use core::sync::atomic::{
    AtomicBool, AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
    fence,
};

static EARLY: AtomicBool = AtomicBool::new(false);
static ACTIVE: AtomicBool = AtomicBool::new(false);
static BEGIN: AtomicU64 = AtomicU64::new(0);
static END: AtomicU64 = AtomicU64::new(0);
static OUTPUT: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// До MMU — только загрузочный ЦП и только простые чтения и записи.
pub fn early(on: bool) {
    if on {
        BEGIN.store(arch::counter(), Relaxed);
    }
    EARLY.store(on, Relaxed);
}

/// Под обычной блокировкой консоли или до запуска вторичных ЦП.
#[inline]
pub fn output(index: usize, f: impl FnOnce()) {
    if !EARLY.load(Relaxed) {
        f();
        return;
    }
    let start = arch::counter();
    f();
    percore::add(&OUTPUT[index], arch::counter().saturating_sub(start));
}

/// Переход от замера загрузки к измерениям рабочего режима.
pub fn start(now: u64) {
    if EARLY.load(Relaxed) {
        EARLY.store(false, Relaxed);
        END.store(now, Relaxed);
        ACTIVE.store(true, Release);
    }
}

#[derive(Clone, Copy)]
#[repr(usize)]
pub enum Kind {
    Wake,
    Masked,
    Irq,
    Lock,
    Populate,
    Protect,
    Remove,
    Rollback,
    Reap,
}

const KINDS: [&str; 9] = [
    "wake", "masked", "irq", "lock", "populate", "protect", "remove", "rollback", "reap",
];
const RANKS: usize = aid_sync::ranks::MAX_RANK as usize + 1;

struct Local {
    version: AtomicU64,
    bins: [AtomicU64; BINS],
    total: AtomicU64,
    peak: AtomicU64,
    late: AtomicU64,
}

impl Local {
    const fn new() -> Self {
        Self {
            version: AtomicU64::new(0),
            bins: [const { AtomicU64::new(0) }; BINS],
            total: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            late: AtomicU64::new(0),
        }
    }

    fn record(&self, ns: u64, extra: impl FnOnce()) {
        let version = self.version.load(Relaxed);
        self.version.store(version.wrapping_add(1), Relaxed);
        fence(Release);
        extra();
        percore::bump(&self.bins[bucket(ns)]);
        self.total
            .store(self.total.load(Relaxed).saturating_add(ns), Relaxed);
        if ns > self.peak.load(Relaxed) {
            self.peak.store(ns, Relaxed);
        }
        if ns > 10_000 {
            percore::bump(&self.late);
        }
        self.version.store(version.wrapping_add(2), Release);
    }

    fn snapshot<T>(&self, extra: impl Fn() -> T) -> Option<(Histogram, T)> {
        for _ in 0..16 {
            let version = self.version.load(Acquire);
            if version & 1 != 0 {
                continue;
            }
            let snapshot = Histogram {
                bins: core::array::from_fn(|i| self.bins[i].load(Relaxed)),
                total_ns: self.total.load(Relaxed),
                peak_ns: self.peak.load(Relaxed),
                over_10us: self.late.load(Relaxed),
            };
            let more = extra();
            fence(Acquire);
            if self.version.load(Relaxed) == version {
                return Some((snapshot, more));
            }
        }
        None
    }
}

pub struct Bank {
    rows: [Local; KINDS.len()],
    waits: [AtomicU64; RANKS],
    wait_ns: [AtomicU64; RANKS],
}

impl Bank {
    pub const fn new() -> Self {
        Self {
            rows: [const { Local::new() }; KINDS.len()],
            waits: [const { AtomicU64::new(0) }; RANKS],
            wait_ns: [const { AtomicU64::new(0) }; RANKS],
        }
    }
}

#[inline(never)]
fn sample(kind: Kind, ns: u64) {
    let Some(data) = percore::current_index().and_then(percore::data_of) else {
        return;
    };
    data.profile.rows[kind as usize].record(ns, || {});
}

#[inline]
pub fn elapsed(kind: Kind, ns: u64) {
    if ACTIVE.load(Relaxed) {
        sample(kind, ns);
    }
}

#[inline]
pub fn ticks(kind: Kind, n: u64) {
    if ACTIVE.load(Relaxed) {
        sample_ticks(kind, n);
    }
}

#[inline(never)]
fn sample_ticks(kind: Kind, n: u64) {
    sample(kind, timer::clock().ns(n));
}

/// Ожидание начинается только при занятом билете. Для неподвижной
/// очереди остаётся прежний независимый сторож взаимоблокировки.
pub fn waiting() -> Option<u64> {
    ACTIVE.load(Relaxed).then(arch::counter_relaxed)
}

pub fn acquired(rank: u8, start: u64) {
    let elapsed = arch::counter_relaxed().saturating_sub(start);
    let ns = timer::clock().ns(elapsed);
    let Some(data) = percore::current_index().and_then(percore::data_of) else {
        return;
    };
    // Счёт ранга и замер ожидания попадают в один и тот же снимок,
    // даже если на другом ЦП уже началось завершение работы.
    data.profile.rows[Kind::Lock as usize].record(ns, || {
        percore::bump(&data.profile.waits[rank as usize]);
        percore::add(&data.profile.wait_ns[rank as usize], ns);
    });
}

pub fn stop() -> bool {
    let active = ACTIVE.load(Relaxed);
    ACTIVE.store(false, Release);
    active
}

pub fn report() {
    let clock = timer::clock();
    let end = END.load(Relaxed);
    let output = |i: usize| clock.ns(OUTPUT[i].load(Relaxed));
    kprintln!(
        "@aid:boot-output init_ns={} measured_ns={} log_ns={} uart_ns={} screen_ns={}",
        clock.ns(end.saturating_sub(crate::summary::entry())),
        clock.ns(end.saturating_sub(BEGIN.load(Relaxed))),
        output(0),
        output(1),
        output(2)
    );
    let online = || {
        (0..smp::table().count)
            .filter(|&i| percore::get(i).is_some_and(|c| c.online.load(Acquire) != 0))
            .filter_map(percore::data_of)
    };
    let mut ranks = [(0u64, 0u64); RANKS];
    for (index, name) in KINDS.into_iter().enumerate() {
        let mut h = Histogram::default();
        for cpu in online() {
            let read_ranks = || {
                (index == Kind::Lock as usize).then(|| {
                    core::array::from_fn::<_, RANKS, _>(|i| {
                        (
                            cpu.profile.waits[i].load(Relaxed),
                            cpu.profile.wait_ns[i].load(Relaxed),
                        )
                    })
                })
            };
            let Some((row, counts)) = cpu.profile.rows[index].snapshot(read_ranks) else {
                kprintln!("@aid:hist name={name} status=busy");
                return;
            };
            h.merge(&row);
            if let Some(counts) = counts {
                for ((n, elapsed), (waits, ns)) in ranks.iter_mut().zip(counts) {
                    *n = n.saturating_add(waits);
                    *elapsed = elapsed.saturating_add(ns);
                }
            }
        }
        kprintln!(
            "@aid:hist name={name} samples={} total_ns={} max_ns={} over_10us={} p50_le_ns={} p95_le_ns={} p99_le_ns={}",
            h.count(),
            h.total_ns,
            h.peak_ns,
            h.over_10us,
            h.percentile_le(50),
            h.percentile_le(95),
            h.percentile_le(99)
        );
    }
    for (rank, (n, ns)) in ranks.into_iter().enumerate() {
        if n != 0 {
            kprintln!("@aid:lock-wait rank={rank} waits={n} total_ns={ns}");
        }
    }
}
