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

use crate::lock::{SpinLock, rank};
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
const INITIALIZING: u32 = 2;

/// Одно целое при одновременных перенастройке и списании на другом ЦП.
/// Версии одной привязки образуют интервал, начинающийся с `first`.
struct Account {
    params: Params,
    first: u32,
    used_ns: u64,
    period_start: u64,
}

/// Сериализует только смену пар `bound`/`sc`. На пути списания и IPC
/// эта блокировка не нужна. Ни одного обращения к планировщику под ней.
static BINDINGS: SpinLock<()> = SpinLock::ranked(rank::SC_BINDINGS, ());

pub struct SchedCtx {
    state: AtomicU32,
    refs: AtomicU32,
    /// Версия параметров: растёт при каждой настройке.
    version: AtomicU32,
    account: SpinLock<Account>,
    /// Поток, исполняющий контекст, или `NONE`.
    bound: AtomicU32,
    total_ns: AtomicU64,
    throttles: AtomicU64,
}

impl SchedCtx {
    const fn new() -> SchedCtx {
        SchedCtx {
            state: AtomicU32::new(FREE),
            refs: AtomicU32::new(0),
            version: AtomicU32::new(0),
            account: SpinLock::ranked(rank::SC_ACCOUNT, Account {
                params: Params::ZERO,
                first: 0,
                used_ns: 0,
                period_start: 0,
            }),
            bound: AtomicU32::new(0),
            total_ns: AtomicU64::new(0),
            throttles: AtomicU64::new(0),
        }
    }

    fn version(&self) -> u32 {
        self.version.load(Ordering::Acquire)
    }

    /// Параметры и их версия — согласованно.
    fn params(&self) -> (Params, u32) {
        let a = self.account.lock();
        (a.params, self.version.load(Ordering::Relaxed))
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
            .compare_exchange(FREE, INITIALIZING, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            c.refs.store(1, Ordering::Relaxed);
            reset(c, Some(Params::DEFAULT), true);
            c.bound.store(NONE, Ordering::Relaxed);
            c.total_ns.store(0, Ordering::Relaxed);
            c.throttles.store(0, Ordering::Relaxed);
            c.state.store(LIVE, Ordering::Release);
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
    let bindings = BINDINGS.lock();
    let tid = c.bound.swap(NONE, Ordering::AcqRel);
    if tid != NONE
        && let Some(t) = thread::get(tid)
    {
        let _ =
            t.sc.compare_exchange(id, NONE, Ordering::AcqRel, Ordering::Relaxed);
    }
    drop(bindings);
    if tid != NONE {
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
    reset(c, Some(p), false);
    let tid = c.bound.load(Ordering::Acquire);
    if tid != NONE {
        sched::update(tid);
    }
}

fn reset(c: &SchedCtx, params: Option<Params>, binding: bool) {
    let mut a = c.account.lock();
    if let Some(p) = params {
        a.params = p;
    }
    a.used_ns = 0;
    a.period_start = crate::arch::counter();
    let next = c.version.load(Ordering::Relaxed).wrapping_add(1);
    if binding {
        a.first = next;
    }
    c.version.store(next, Ordering::Release);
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
    let bindings = BINDINGS.lock();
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
    reset(c, None, true);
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
    drop(bindings);
    sched::update(tid);
    Ok(())
}

/// Поток снят или освобождён: его контекст свободен для другого. Звать после смены
/// состояния потока (`thread::mark_dead`, освобождение слота) — пара с проверкой в `bind`.
pub fn unbind_thread(tid: u32) {
    let Some(t) = thread::get(tid) else {
        return;
    };
    let _bindings = BINDINGS.lock();
    core::sync::atomic::fence(Ordering::SeqCst);
    let id = t.sc.swap(NONE, Ordering::AcqRel);
    if let Some(c) = TABLE.get(id as usize) {
        let _ = c
            .bound
            .compare_exchange(tid, NONE, Ordering::AcqRel, Ordering::Relaxed);
    }
}

/// Номер слота, считанный без ссылки, пригоден только для сравнения
/// с уже применённым билетом. За время между чтениями слот могли
/// передать другому потоку. Устанавливать по нему новый билет нельзя.
pub struct Binding {
    owner: u32,
    observed: u32,
}

impl Binding {
    pub fn of(owner: u32) -> Self {
        let observed = thread::get(owner).map_or(NONE, |t| t.sc.load(Ordering::Acquire));
        Self { owner, observed }
    }

    pub fn unchanged(&self, applied: u64) -> bool {
        let candidate = get(self.observed).map_or(thread::APPLIED_DEFAULT, |ctx| {
            tag(self.observed, ctx.version())
        });
        applied == candidate
    }

    /// Медленный путь: заново читаем обе стороны связи, затем берём
    /// параметры с их версией. Порядок SC_BINDINGS → SC_ACCOUNT.
    pub fn params(&self) -> Option<(u64, Params)> {
        let _bindings = BINDINGS.lock();
        let sc = thread::get(self.owner)?.sc.load(Ordering::Acquire);
        let c = get(sc)?;
        if c.bound.load(Ordering::Acquire) != self.owner {
            return None;
        }
        let (p, version) = c.params();
        Some((tag(sc, version), p))
    }
}

/// ЦП-ядро, заданное контекстом потока.
pub fn core_of(tid: u32) -> Option<usize> {
    let core = Binding::of(tid).params()?.1.core;
    (core != NONE).then_some(core as usize)
}

/// Перестановка между чтением номера и получением параметров.
/// Оба незапущенных потока удерживаются самопроверкой `timers`.
pub fn check_rebind(a: u32, b: u32) -> Result<(), &'static str> {
    let old = create().ok_or("нет первого контекста")?;
    let Some(new) = create() else {
        release(old);
        return Err("нет второго контекста");
    };
    let result = (|| {
        bind(old, a).map_err(|_| "не удалось привязать первый контекст")?;
        let before = Binding::of(a);
        let (ticket, _) = before.params().ok_or("нет привязки первого потока")?;
        bind(new, a).map_err(|_| "не удалось заменить первый контекст")?;
        bind(old, b).map_err(|_| "не удалось передать прежний контекст второму")?;
        let (after, _) = before.params().ok_or("нет привязки после замены")?;
        let _ = charge(ticket, 321, crate::arch::counter());
        let _ = charge(after, 123, crate::arch::counter());
        if before.unchanged(ticket) || !Binding::of(a).unchanged(after)
            || TABLE[old as usize].stats() != (0, 0) || TABLE[new as usize].stats() != (123, 0)
        {
            return Err("устаревшее чтение привязки изменило чужой счёт");
        }
        Ok(())
    })();
    release(old);
    release(new);
    result
}

/// Учесть отрезок исполнения длиной `ns` до `now`. Возвращает остаток бюджета в нс и
/// конец периода в тиках. При бюджете на весь период таймер ограничения не нужен.
fn account_period(a: &mut Account, ns: u64, now: u64) -> Option<(u64, u64)> {
    let budget = a.params.budget_ns;
    let period_ns = a.params.period_ns;
    if budget == 0 || budget >= period_ns {
        return None;
    }
    let clock = timer::clock();
    let period = clock.ticks(period_ns).max(1);
    let mut start = a.period_start;
    let elapsed = now.saturating_sub(start);
    // Привязка или перенастройка могла прийти посреди исполнения. В общий счётчик
    // время уже вошло целиком, на новый бюджет идёт только часть с его начала.
    let ns = ns.min(clock.ns(elapsed));
    let prior = a.used_ns;
    let used = if elapsed < period {
        prior.saturating_add(ns)
    } else {
        // Сохраняем фазу даже при позднем прерывании. Списанное после последней
        // границы старым бюджетом не оплачивается.
        let passed = elapsed / period;
        let phase = elapsed % period;
        start = now - phase;
        a.period_start = start;
        let current = ns.min(clock.ns(phase));
        let debt = aid_sched::budget_debt(budget, period_ns, passed, prior, ns - current);
        current.saturating_add(debt)
    };
    if used != prior {
        a.used_ns = used;
    }
    Some((budget.saturating_sub(used), start.saturating_add(period)))
}

pub const fn tag(id: u32, version: u32) -> u64 {
    ((id as u64) << 32) | version as u64
}

/// Списываем с контекста, на котором началось исполнение. К моменту
/// ответа ожидание клиента уже могло завершиться. Обновление параметров
/// сохраняет общий счёт, новая привязка или занятие слота — другой владелец.
fn access<R>(tag: u64, f: impl FnOnce(&SchedCtx, &mut Account) -> R) -> Option<R> {
    let c = get((tag >> 32) as u32)?;
    let mut a = c.account.lock();
    let current = c.version.load(Ordering::Relaxed);
    if c.state.load(Ordering::Acquire) != LIVE
        || (tag as u32).wrapping_sub(a.first) > current.wrapping_sub(a.first)
    {
        return None;
    }
    Some(f(c, &mut a))
}

/// `Some(t)` — бюджет исчерпан до `t` (значение счётчика).
pub fn charge(tag: u64, ns: u64, now: u64) -> Option<u64> {
    access(tag, |c, a| {
        c.total_ns.fetch_add(ns, Ordering::Relaxed);
        let (left, at) = account_period(a, ns, now)?;
        if left != 0 {
            return None;
        }
        c.throttles.fetch_add(1, Ordering::Relaxed);
        Some(at)
    })?
}

/// Сколько бюджета осталось в текущем периоде; `None` — бюджет не ограничен.
pub fn budget_left_ns(tag: u64, now: u64) -> Option<u64> {
    access(tag, |_, a| account_period(a, 0, now))?.map(|(left, _)| left)
}

/// Погасить долг за прошедшие периоды. Если бюджет всё ещё исчерпан, вернуть
/// следующий срок пополнения в тиках.
pub fn replenish(tag: u64, now: u64) -> Option<u64> {
    let (left, at) = access(tag, |_, a| account_period(a, 0, now))??;
    (left == 0).then_some(at)
}

/// Самопроверка timers. Время задаём явно, чтобы задержки хоста не влияли на границы
/// периодов. Контекст без привязки и без квоты процесса, до запуска init.
pub fn selftest() -> Result<(), &'static str> {
    const MS: u64 = 1_000_000;
    let id = create().ok_or("нет контекста для проверки бюджета")?;
    let c = &TABLE[id as usize];
    let period = timer::clock().ticks(10 * MS);
    let step = timer::clock().ticks(MS);
    let reset = |budget_ns| {
        configure(id, Params { budget_ns, period_ns: 10 * MS, ..Params::DEFAULT });
        c.account.lock().period_start
    };
    let ticket = || tag(id, c.version());
    let start = reset(10 * MS);
    let full = charge(ticket(), 10 * MS, start + period).is_none() && c.stats() == (10 * MS, 0);

    // Поток исполнялся 5 мс, но новые параметры действуют только последнюю миллисекунду.
    let now = reset(2 * MS) + step;
    let remaining = (2 * MS).saturating_sub(timer::clock().ns(step));
    let fresh = charge(ticket(), 5 * MS, now).is_none() && budget_left_ns(ticket(), now) == Some(remaining);

    // Задержка до 11 мс: первые 9 мс покрывает старый бюджет, в новом списано 2 мс.
    let now = reset(9 * MS) + period + step;
    let late = charge(ticket(), 11 * MS, now).is_none() && budget_left_ns(ticket(), now) == Some(7 * MS);

    // Исполнение только с 9-й до 11-й мс. Свободный остаток прошлого периода сгорает.
    let now = reset(2 * MS) + period + step;
    let split = charge(ticket(), 2 * MS, now).is_none() && budget_left_ns(ticket(), now) == Some(remaining);

    // Из 7 мс три полных периода погасили 6 мс. Следующий срок всё ещё на исходной сетке.
    let start = reset(2 * MS);
    let due = charge(ticket(), 7 * MS, start + 7 * step);
    let now = start + 3 * period + step;
    let debt = due == Some(start + period)
        && replenish(ticket(), now).is_none()
        && budget_left_ns(ticket(), now) == Some(MS)
        && charge(ticket(), MS, now + step) == Some(start + 4 * period);
    let old = ticket();
    let before = c.stats();
    self::reset(c, None, true);
    let stale = charge(old, 20 * MS, now).is_some() || c.stats() != before;
    release(id);
    if stale {
        Err("старая привязка изменила бюджет следующей")
    } else if !full {
        Err("ограничен бюджет на весь период")
    } else if !fresh {
        Err("на новый бюджет списано время до перенастройки")
    } else if !late || !split {
        Err("время неверно разделено на границе периодов")
    } else if !debt {
        Err("опоздавшее пополнение не учло прошедшие периоды")
    } else {
        Ok(())
    }
}
