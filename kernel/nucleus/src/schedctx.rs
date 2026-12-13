// SPDX-License-Identifier: Apache-2.0
//! Контексты планирования (раздел 9.4, веха M2.3): процессорное время как объект.
//!
//! Контекст задаёт вес и срез EEVDF, бюджет за период и ЦП-ядро. Исполняет его один
//! поток (одалживание контекста серверу на время IPC — M2.4). Поток без контекста
//! исполняется с параметрами по умолчанию. Параметры домашнее ЦП-ядро потока сверяет
//! при планировании (по версии); бюджет расходует и пополняет тоже оно. Менять
//! параметры может только держатель `SchedControl` — процессорное время не берётся
//! из воздуха.
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use aid_sched::{
    SLICE_DEFAULT_NS, SLICE_MAX_NS, SLICE_MIN_NS, WEIGHT_DEFAULT, WEIGHT_MAX, WEIGHT_MIN,
};

use crate::lock::SpinLock;
use crate::{sched, thread, timer};

pub const MAX_SCHEDCTX: usize = 256;
/// «Нет»: ни потока, ни контекста, ни ЦП-ядра.
pub const NONE: u32 = u32::MAX;
/// Бюджет не короче этого: меньше — дороже самого учёта.
pub const BUDGET_MIN_NS: u64 = 100_000;
pub const PERIOD_MAX_NS: u64 = 10_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    pub weight: u32,
    pub slice_ns: u64,
    /// Бюджет за период; 0 — без ограничения.
    pub budget_ns: u64,
    pub period_ns: u64,
    /// ЦП-ядро; `NONE` — любое.
    pub core: u32,
}

impl Params {
    /// Нулевые параметры — у свободного слота (таблица ложится в .bss).
    const ZERO: Params = Params {
        weight: 0,
        slice_ns: 0,
        budget_ns: 0,
        period_ns: 0,
        core: 0,
    };

    pub const DEFAULT: Params = Params {
        weight: WEIGHT_DEFAULT,
        slice_ns: SLICE_DEFAULT_NS,
        budget_ns: 0,
        period_ns: 0,
        core: NONE,
    };

    /// Параметры из регистров `SCHEDCTX_CONFIGURE`; `None` — недопустимы.
    pub fn from_abi(
        weight: u64,
        slice: u64,
        budget: u64,
        period: u64,
        core: u64,
        cores: usize,
    ) -> Option<Params> {
        let weight = u32::try_from(weight).ok()?;
        if !(WEIGHT_MIN..=WEIGHT_MAX).contains(&weight)
            || !(SLICE_MIN_NS..=SLICE_MAX_NS).contains(&slice)
        {
            return None;
        }
        if budget != 0 && (budget < BUDGET_MIN_NS || period < budget || period > PERIOD_MAX_NS) {
            return None;
        }
        let core = match core {
            aid_abi::ANY_CORE => NONE,
            c if (c as usize) < cores => c as u32,
            _ => return None,
        };
        Some(Params {
            weight,
            slice_ns: slice,
            budget_ns: budget,
            period_ns: if budget == 0 { 0 } else { period },
            core,
        })
    }
}

/// Слот свободен / занят: занимает create, освобождает последний release — после
/// того как отвязал поток, так что занятый слот никогда не делят два контекста.
const FREE: u32 = 0;
const LIVE: u32 = 1;

pub struct SchedCtx {
    state: AtomicU32,
    refs: AtomicU32,
    /// Версия параметров: растёт при каждой настройке.
    version: AtomicU32,
    params: SpinLock<Params>,
    /// Копии бюджета и периода для учёта времени без блокировки (пишутся под `params`).
    /// На миг перенастройки пара может быть рассогласована — учёт это переживает.
    budget_ns: AtomicU64,
    period_ns: AtomicU64,
    /// Поток, исполняющий контекст, или `NONE`.
    bound: AtomicU32,
    // Бюджет: трогает домашнее ЦП-ядро привязанного потока.
    used_ns: AtomicU64,
    /// Начало текущего периода (значение счётчика).
    period_start: AtomicU64,
    total_ns: AtomicU64,
    throttles: AtomicU64,
}

impl SchedCtx {
    const fn new() -> SchedCtx {
        SchedCtx {
            state: AtomicU32::new(FREE),
            refs: AtomicU32::new(0),
            version: AtomicU32::new(0),
            params: SpinLock::new(Params::ZERO),
            budget_ns: AtomicU64::new(0),
            period_ns: AtomicU64::new(0),
            bound: AtomicU32::new(0),
            used_ns: AtomicU64::new(0),
            period_start: AtomicU64::new(0),
            total_ns: AtomicU64::new(0),
            throttles: AtomicU64::new(0),
        }
    }

    pub fn version(&self) -> u32 {
        self.version.load(Ordering::Acquire)
    }

    /// Параметры и их версия — согласованно.
    pub fn params(&self) -> (Params, u32) {
        let p = self.params.lock();
        (*p, self.version.load(Ordering::Relaxed))
    }

    /// Израсходовано всего и сколько раз бюджет исчерпан.
    pub fn stats(&self) -> (u64, u64) {
        (
            self.total_ns.load(Ordering::Relaxed),
            self.throttles.load(Ordering::Relaxed),
        )
    }
}

static TABLE: [SchedCtx; MAX_SCHEDCTX] = [const { SchedCtx::new() }; MAX_SCHEDCTX];

/// Живых контекстов планирования (снимок, ADR 060).
pub fn live() -> usize {
    TABLE
        .iter()
        .filter(|c| c.state.load(Ordering::Acquire) != FREE)
        .count()
}

pub fn get(id: u32) -> Option<&'static SchedCtx> {
    TABLE
        .get(id as usize)
        .filter(|c| c.state.load(Ordering::Acquire) == LIVE)
}

/// Новый контекст с параметрами по умолчанию и одной ссылкой (на его capability).
pub fn create() -> Option<u32> {
    for (id, c) in TABLE.iter().enumerate() {
        if c.state
            .compare_exchange(FREE, LIVE, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            c.refs.store(1, Ordering::Relaxed);
            set_params(c, Params::DEFAULT);
            c.bound.store(NONE, Ordering::Relaxed);
            c.used_ns.store(0, Ordering::Relaxed);
            c.period_start.store(0, Ordering::Relaxed);
            c.total_ns.store(0, Ordering::Relaxed);
            c.throttles.store(0, Ordering::Relaxed);
            return Some(id as u32);
        }
    }
    None
}

pub fn retain(id: u32) {
    if let Some(c) = get(id) {
        c.refs.fetch_add(1, Ordering::Relaxed);
    }
}

/// Последняя ссылка: контекст отвязывается от потока, тот возвращается к параметрам по
/// умолчанию.
pub fn release(id: u32) {
    let Some(c) = get(id) else {
        return;
    };
    if c.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
        return;
    }
    // Ссылок больше нет — слот наш: отвязать поток и только потом отдать слот.
    let tid = c.bound.swap(NONE, Ordering::AcqRel);
    if tid != NONE
        && let Some(t) = thread::get(tid)
    {
        let _ =
            t.sc.compare_exchange(id, NONE, Ordering::AcqRel, Ordering::Relaxed);
        sched::update(tid);
    }
    // Владелец — до того, как слот снова станет свободным, квота — после (ADR 057).
    let quota = crate::pool::unbind(crate::pool::Kind::SchedCtx, id);
    c.state.store(FREE, Ordering::Release);
    quota.finish();
}

/// Новые параметры; поток контекста применит их на своём ЦП-ядре.
pub fn configure(id: u32, p: Params) {
    let Some(c) = get(id) else {
        return;
    };
    set_params(c, p);
    c.used_ns.store(0, Ordering::Relaxed);
    c.period_start
        .store(crate::arch::counter(), Ordering::Relaxed);
    let tid = c.bound.load(Ordering::Acquire);
    if tid != NONE {
        sched::update(tid);
    }
}

/// Новые параметры, их копии для учёта и новая версия — под блокировкой параметров.
fn set_params(c: &SchedCtx, p: Params) {
    let mut params = c.params.lock();
    *params = p;
    c.budget_ns.store(p.budget_ns, Ordering::Relaxed);
    c.period_ns.store(p.period_ns, Ordering::Relaxed);
    c.version.fetch_add(1, Ordering::Release);
}

/// Бюджет и период для учёта (без блокировки).
fn budget(c: &SchedCtx) -> (u64, u64) {
    (
        c.budget_ns.load(Ordering::Relaxed),
        c.period_ns.load(Ordering::Relaxed),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BindError {
    /// Контекст уже исполняет другой поток.
    Busy,
    NoSuchThread,
}

/// Поток жив: создан или запущен и ещё не снят (у снятого и свободного слота контекста
/// быть не должно).
fn alive(t: &thread::Tcb) -> bool {
    matches!(
        t.state(),
        thread::State::New | thread::State::Runnable | thread::State::Blocked
    )
}

/// Привязать контекст к потоку; прежний контекст потока отвязывается. Связь двусторонняя
/// (`SchedCtx::bound` и `Tcb::sc`) и после успеха согласована с обеих сторон. Вызывающий
/// держит ссылку на поток, поэтому его слот не освободится посреди привязки; а снятие потока
/// (`unbind_thread` после `thread::mark_dead`) и привязка разведены парой «запись — барьер —
/// чтение» с обеих сторон: либо привязка видит снятый поток и откатывается, либо снятие
/// видит привязку и снимает её.
pub fn bind(id: u32, tid: u32) -> Result<(), BindError> {
    let c = get(id).ok_or(BindError::NoSuchThread)?;
    let t = thread::get(tid).ok_or(BindError::NoSuchThread)?;
    if !alive(t) {
        return Err(BindError::NoSuchThread);
    }
    match c
        .bound
        .compare_exchange(NONE, tid, Ordering::AcqRel, Ordering::Acquire)
    {
        Ok(_) => {}
        // Уже привязан к этому потоку — успех, только если и обратная связь на месте.
        Err(cur) if cur == tid && t.sc.load(Ordering::Acquire) == id => return Ok(()),
        Err(cur) if cur == tid => {}
        Err(_) => return Err(BindError::Busy),
    }
    c.used_ns.store(0, Ordering::Relaxed);
    c.period_start
        .store(crate::arch::counter(), Ordering::Relaxed);
    let old = t.sc.swap(id, Ordering::AcqRel);
    if old != NONE
        && old != id
        && let Some(o) = TABLE.get(old as usize)
    {
        let _ = o
            .bound
            .compare_exchange(tid, NONE, Ordering::AcqRel, Ordering::Relaxed);
    }
    core::sync::atomic::fence(Ordering::SeqCst);
    if !alive(t) {
        // Поток сняли, пока привязывали: снятие могло не увидеть новой связи — снять её здесь.
        let _ =
            t.sc.compare_exchange(id, NONE, Ordering::AcqRel, Ordering::Relaxed);
        let _ = c
            .bound
            .compare_exchange(tid, NONE, Ordering::AcqRel, Ordering::Relaxed);
        return Err(BindError::NoSuchThread);
    }
    sched::update(tid);
    Ok(())
}

/// Поток снят или освобождён: его контекст свободен для другого. Звать после смены
/// состояния потока (`thread::mark_dead`, освобождение слота) — пара с проверкой в `bind`.
pub fn unbind_thread(tid: u32) {
    let Some(t) = thread::get(tid) else {
        return;
    };
    core::sync::atomic::fence(Ordering::SeqCst);
    let id = t.sc.swap(NONE, Ordering::AcqRel);
    if let Some(c) = TABLE.get(id as usize) {
        let _ = c
            .bound
            .compare_exchange(tid, NONE, Ordering::AcqRel, Ordering::Relaxed);
    }
}

/// ЦП-ядро, заданное контекстом потока.
pub fn core_of(tid: u32) -> Option<usize> {
    let sc = thread::get(tid)?.sc.load(Ordering::Acquire);
    let core = get(sc)?.params().0.core;
    (core != NONE).then_some(core as usize)
}

/// Начать новый период, если текущий истёк.
fn roll(c: &SchedCtx, period_ns: u64, now: u64) {
    let period = timer::clock().ticks(period_ns).max(1);
    let start = c.period_start.load(Ordering::Relaxed);
    if now.saturating_sub(start) >= period {
        c.period_start.store(now, Ordering::Relaxed);
        c.used_ns.store(0, Ordering::Relaxed);
    }
}

/// Списать `ns` исполнения с контекста. `Some(t)` — бюджет исчерпан, пополнение в
/// момент `t` (значение счётчика).
pub fn charge(id: u32, ns: u64, now: u64) -> Option<u64> {
    let c = get(id)?;
    c.total_ns.fetch_add(ns, Ordering::Relaxed);
    let (budget_ns, period_ns) = budget(c);
    if budget_ns == 0 {
        return None;
    }
    roll(c, period_ns, now);
    let used = c.used_ns.fetch_add(ns, Ordering::Relaxed) + ns;
    if used < budget_ns {
        return None;
    }
    c.throttles.fetch_add(1, Ordering::Relaxed);
    let period = timer::clock().ticks(period_ns);
    Some(
        c.period_start
            .load(Ordering::Relaxed)
            .saturating_add(period),
    )
}

/// Сколько бюджета осталось в текущем периоде; `None` — бюджет не ограничен.
pub fn budget_left_ns(id: u32, now: u64) -> Option<u64> {
    let c = get(id)?;
    let (budget_ns, period_ns) = budget(c);
    if budget_ns == 0 {
        return None;
    }
    roll(c, period_ns, now);
    Some(budget_ns.saturating_sub(c.used_ns.load(Ordering::Relaxed)))
}

/// Пополнить бюджет: новый период с момента `now`. Перерасход (таймер сработал позже
/// конца бюджета) переносится долгом в новый период, как в CBS: долгосрочная доля
/// точна при любой задержке прерывания. `true` — бюджет снова есть.
pub fn replenish(id: u32, now: u64) -> bool {
    let Some(c) = get(id) else {
        return true;
    };
    let (budget_ns, _) = budget(c);
    c.period_start.store(now, Ordering::Relaxed);
    let debt = c.used_ns.load(Ordering::Relaxed).saturating_sub(budget_ns);
    c.used_ns.store(debt, Ordering::Relaxed);
    budget_ns == 0 || debt < budget_ns
}
