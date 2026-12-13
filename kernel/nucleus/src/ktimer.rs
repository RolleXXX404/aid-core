// SPDX-License-Identifier: Apache-2.0
//! Объекты-таймеры (раздел 13.2, веха M3.2): срабатывание шлёт событие цели таймера —
//! биты уведомления или пакет порта (`port::Target`, 11.3): поток ждёт таймеры,
//! прерывания и сообщения одним ожиданием. Цель меняет `PORT_BIND`; срабатывание идёт под
//! блокировкой цели, так что прежняя цель после перепривязки событий не получает.
//!
//! Таймер ставится в очередь того ЦП-ядра, где его взвели, и у объекта не больше одной
//! действующей записи. Перевзвод и снятие убирают прежнюю запись: на своём ЦП-ядре —
//! сразу, на чужом — просьбой подмести её очередь (`ipi::Work::Sweep`), так что частые
//! перевзводы не копят записей. Поколение растёт с каждым взводом: запись с чужим
//! поколением, сработавшая до уборки, ничего не сигналит.
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU32, Ordering};

use aid_abi::Error;
use aid_time::TimerId;

use crate::ipi::{self, Work};
use crate::lock::SpinLock;
use crate::port::Target;
use crate::{percore, timer};

pub const MAX_TIMERS: usize = 64;

const FREE: u32 = 0;
const LIVE: u32 = 1;

/// Аргумент записи: `поколение << 32 | ONESHOT? | номер объекта`.
const ONESHOT: u64 = 1 << 31;
const ID_MASK: u64 = 0xffff;

pub struct Timer {
    state: AtomicU32,
    refs: AtomicU32,
    /// Цель событий (`None` — таймер ни к чему не привязан); её ссылку держит таймер.
    target: SpinLock<Option<Target>>,
    /// Поколение взвода: срабатывание с другим поколением устарело.
    generation: AtomicU32,
    /// Действующая запись: `(ЦП-ядро + 1) << 32 | номер таймера` в его очереди; 0 — нет.
    /// Взводы и снятие одного объекта идут под этой блокировкой.
    entry: SpinLock<u64>,
}

impl Timer {
    const fn new() -> Timer {
        Timer {
            state: AtomicU32::new(FREE),
            refs: AtomicU32::new(0),
            target: SpinLock::new(None),
            generation: AtomicU32::new(0),
            entry: SpinLock::new(0),
        }
    }
}

static TABLE: [Timer; MAX_TIMERS] = [const { Timer::new() }; MAX_TIMERS];

fn get(id: u32) -> Option<&'static Timer> {
    TABLE
        .get(id as usize)
        .filter(|t| t.state.load(Ordering::Acquire) == LIVE)
}

/// Новый таймер с целью `target` (её ссылку таймер уже держит).
pub fn create(target: Option<Target>) -> Result<u32, Error> {
    let (id, t) = TABLE
        .iter()
        .enumerate()
        .find(|(_, t)| {
            t.state
                .compare_exchange(FREE, LIVE, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        })
        .ok_or(Error::NoResources)?;
    *t.target.lock() = target;
    t.generation.fetch_add(1, Ordering::Relaxed);
    *t.entry.lock() = 0;
    t.refs.store(1, Ordering::Release);
    Ok(id as u32)
}

pub fn retain(id: u32) {
    if let Some(t) = get(id) {
        t.refs.fetch_add(1, Ordering::Relaxed);
    }
}

/// Последняя ссылка: таймер снят, его цель — в ответе, её отпускает вызывающий.
pub fn release(id: u32) -> Option<Target> {
    let t = get(id)?;
    if t.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
        return None;
    }
    {
        let mut entry = t.entry.lock();
        t.generation.fetch_add(1, Ordering::AcqRel);
        drop_entry(id, core::mem::take(&mut *entry));
    }
    let target = t.target.lock().take();
    // Владелец — до того, как слот снова станет свободным, квота — после (ADR 057).
    let quota = crate::pool::unbind(crate::pool::Kind::Timer, id);
    t.state.store(FREE, Ordering::Release);
    quota.finish();
    target
}

/// Сменить цель таймера (ссылку на новую вызывающий уже взял); прежняя — в ответе.
pub fn rebind(id: u32, target: Option<Target>) -> Result<Option<Target>, Error> {
    let t = get(id).ok_or(Error::BadState)?;
    Ok(core::mem::replace(&mut *t.target.lock(), target))
}

/// Убрать запись `entry` объекта `id` (его поколение уже сменилось).
fn drop_entry(id: u32, entry: u64) {
    let Some(core) = (entry >> 32).checked_sub(1) else {
        return;
    };
    if Some(core as usize) == percore::current_index() {
        timer::cancel(TimerId(entry as u32));
    } else {
        ipi::post(core as usize, Work::Sweep, id);
    }
}

/// Взвести: через `after_ns`, с периодом `period_ns` (0 — однократно), на этом ЦП-ядре;
/// `after_ns` = 0 — снять. `NO_RESOURCES` — квота таймеров ЦП-ядра исчерпана.
/// Запись очереди — в доле процесса `pid`, взводящего таймер (AUD-06).
pub fn set(pid: u32, id: u32, after_ns: u64, period_ns: u64, slack_ns: u64) -> Result<(), Error> {
    if period_ns != 0 && period_ns < aid_abi::timer::PERIOD_MIN_NS {
        return Err(Error::InvalidArgs);
    }
    let t = get(id).ok_or(Error::BadState)?;
    let me = percore::current_index().ok_or(Error::Internal)?;
    let mut entry = t.entry.lock();
    let generation = t.generation.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
    drop_entry(id, core::mem::take(&mut *entry));
    if after_ns == 0 {
        return Ok(());
    }
    let oneshot = if period_ns == 0 { ONESHOT } else { 0 };
    let arg = (u64::from(generation) << 32) | oneshot | u64::from(id);
    let tm = timer::add_user(
        pid,
        after_ns,
        slack_ns,
        period_ns,
        on_fire,
        arg,
    )
    .ok_or(Error::NoResources)?;
    *entry = ((me as u64 + 1) << 32) | u64::from(tm.0);
    Ok(())
}

fn on_fire(tm: TimerId, arg: u64) {
    let (id, generation) = ((arg & ID_MASK) as u32, (arg >> 32) as u32);
    let current = TABLE
        .get(id as usize)
        .filter(|t| t.state.load(Ordering::Acquire) == LIVE)
        .filter(|t| t.generation.load(Ordering::Acquire) == generation);
    let Some(t) = current else {
        // Устаревший взвод (перевзведён, снят или таймер уничтожен), ещё не убранный.
        timer::cancel(tm);
        return;
    };
    if arg & ONESHOT != 0
        && let Some(me) = percore::current_index()
    {
        // Однократная запись вынута из очереди: её номер больше не наш.
        let mut entry = t.entry.lock();
        if *entry == ((me as u64 + 1) << 32) | u64::from(tm.0) {
            *entry = 0;
        }
    }
    // Под блокировкой цели: перепривязка не проскочит между чтением цели и событием. Поколение
    // — ещё раз под ней: таймер могли уничтожить и создать заново в том же слоте после первой
    // сверки, и его цель — уже чужая (`release` и `create` меняют цель под этой блокировкой).
    let target = t.target.lock();
    if t.generation.load(Ordering::Acquire) != generation {
        return;
    }
    if let Some(target) = *target {
        target.fire(aid_abi::port::TIMER, 0);
    }
}

/// Просьба с другого ЦП-ядра: убрать из очереди этого ЦП-ядра записи объекта `id` с
/// устаревшим поколением.
pub fn sweep(id: u32) {
    let Some(t) = TABLE.get(id as usize) else {
        return;
    };
    let live = t.state.load(Ordering::Acquire) == LIVE;
    let generation = t.generation.load(Ordering::Acquire);
    timer::cancel_where(|&(callback, arg)| {
        core::ptr::fn_addr_eq(callback, on_fire as timer::Callback)
            && (arg & ID_MASK) as u32 == id
            && (!live || (arg >> 32) as u32 != generation)
    });
}

pub fn live() -> usize {
    TABLE
        .iter()
        .filter(|t| t.state.load(Ordering::Acquire) == LIVE)
        .count()
}
