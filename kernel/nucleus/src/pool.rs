// SPDX-License-Identifier: Apache-2.0
//! Пулы памяти программ как объекты ядра (раздел 7.2, ADR 057).
//!
//! Деньги и квоты — `aid_mm::Pools` под блокировкой кадров (`frames::with_pools`): проверка и
//! списание — один шаг. Здесь — что видно программам и ядру поверх: корневой пул программ
//! (лимит — ёмкость пула программ, квоты — слоты таблиц объектов), ссылки capability на пул,
//! пул-владелец каждого слота объекта с квотой (боковая таблица `OWNER`) и цель событий давления.
//!
//! Квота объекта занимается до слота (`take`), а в разборе слота владелец снимается из `OWNER`
//! до того, как слот станет свободным (`unbind` — новый владелец не встретится со старым), и
//! квота возвращается пулу уже после (`Unbound::finish`). Сумма квот всех пулов не больше слотов
//! (вырезание), поэтому занятых слотов не больше квот, и процесс в пределах своей квоты всегда
//! находит слот — не упирается в чужие объекты.
//!
//! Давление: переход занятого выше мягкого лимита отмечается битом (`note_pressure`, из-под
//! блокировки кадров) и отложенной работой; пакет наблюдателю порта шлёт `fire_pending` без
//! блокировок, в конце системного вызова. Порядок: цель пула (привязка источника) → порт.
//!
//! Цель давления — наблюдатель порта *без ссылки на порт* (`port::Watch` с поколением слота):
//! порт, созданный процессом пула, числится в квоте этого пула и держит его, и сильная ссылка
//! пула на порт замкнула бы цикл — ни пул, ни порт не разобрались бы. Закрытый порт просто
//! перестаёт получать пакеты: устаревший наблюдатель никуда не попадает (как у прочих
//! источников, ADR 038).
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU16, AtomicU32, Ordering};

use aid_abi::Error;
use aid_mm::pool::{KINDS, MAX_POOLS, POOL_KIND};
use aid_mm::{Pool, PoolError};

use crate::lock::SpinLock;
use crate::port::{Target, Watch};
use crate::{cap, channel, frames, ipc, ktimer, notify, port, process, ring, schedctx, thread, vm};

/// Без пула: объект ядра (буфер трассировки), учёта нет.
pub const NONE: u16 = frames::KERNEL;

/// Вид объекта с квотой (`aid_abi::pool::*`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum Kind {
    Process = aid_abi::pool::PROCESS,
    Thread = aid_abi::pool::THREAD,
    MemObj = aid_abi::pool::MEMOBJ,
    Endpoint = aid_abi::pool::ENDPOINT,
    Notification = aid_abi::pool::NOTIFICATION,
    Channel = aid_abi::pool::CHANNEL,
    Timer = aid_abi::pool::TIMER,
    Ring = aid_abi::pool::RING,
    Port = aid_abi::pool::PORT,
    SchedCtx = aid_abi::pool::SCHED_CTX,
    Revoker = aid_abi::pool::REVOKER,
}

const _: () = assert!(KINDS == aid_abi::pool::KINDS && POOL_KIND == aid_abi::pool::POOL);

/// Слотов каждого вида (индекс — вид).
const CAPACITY: [usize; KINDS] = [
    process::MAX_PROCESSES,
    thread::MAX_THREADS,
    vm::MAX_MEMOBJS,
    ipc::MAX_ENDPOINTS,
    notify::MAX_NOTIFICATIONS,
    channel::MAX_CHANNELS,
    ktimer::MAX_TIMERS,
    ring::MAX_RINGS,
    port::MAX_PORTS,
    schedctx::MAX_SCHEDCTX,
    cap::REVOKERS,
    MAX_POOLS,
];

const fn base(kind: usize) -> usize {
    let mut i = 0;
    let mut sum = 0;
    while i < kind {
        sum += CAPACITY[i];
        i += 1;
    }
    sum
}

const SLOTS: usize = base(KINDS);

/// Слотов вида `kind` (`aid_abi::pool`) в таблицах ядра (снимок, ADR 060).
pub fn capacity(kind: usize) -> usize {
    CAPACITY.get(kind).copied().unwrap_or(0)
}

/// Пул-владелец слота: номер пула + 1 (0 — нет: слот свободен или объект ядра).
static OWNER: [AtomicU16; SLOTS] = [const { AtomicU16::new(0) }; SLOTS];

fn owner_cell(kind: Kind, id: u32) -> Option<&'static AtomicU16> {
    let k = kind as usize;
    let i = usize::try_from(id).ok().filter(|&i| i < CAPACITY[k])?;
    OWNER.get(base(k) + i)
}

/// Корневой пул программ (`u16::MAX` — ещё не создан).
static ROOT: AtomicU16 = AtomicU16::new(NONE);

/// Наблюдатели давления по слотам пулов (без ссылки на порт); блокировка — привязки источника
/// (до порта).
static TARGETS: [SpinLock<Option<Watch>>; MAX_POOLS] =
    [const { SpinLock::new(None) }; MAX_POOLS];

/// Пулы с невыданным событием давления (бит — слот).
static PRESSURE: AtomicU32 = AtomicU32::new(0);

fn to_abi(e: PoolError) -> Error {
    match e {
        PoolError::LimitExceeded(_) => Error::NoMemory,
        PoolError::QuotaExceeded(_) | PoolError::TooManyPools => Error::NoResources,
        PoolError::InvalidArgs => Error::InvalidArgs,
        PoolError::NoSuchPool | PoolError::Dying => Error::BadState,
    }
}

/// Корневой пул программ — перед запуском init: лимит — весь пул программ (кадров в нём ещё
/// никто не брал), квоты — слоты, кроме занятых ядром (буфер трассировки).
pub fn init_root() -> Result<u16, Error> {
    let f = frames::get();
    let limit = f.user_frames << f.shift;
    let mut quota = [0u32; KINDS];
    for (q, &c) in quota.iter_mut().zip(&CAPACITY) {
        *q = c as u32;
    }
    quota[Kind::MemObj as usize] -= vm::wired() as u32;
    // Сам корень занимает слот пула.
    quota[POOL_KIND] -= 1;
    let id = frames::with_pools(|p| p.create_root(limit, quota)).map_err(to_abi)?;
    ROOT.store(id, Ordering::Release);
    Ok(id)
}

pub fn root() -> u16 {
    ROOT.load(Ordering::Acquire)
}

/// Ссылка capability на пул.
pub fn retain(id: u32) {
    if let Ok(id) = u16::try_from(id) {
        let _ = frames::with_pools(|p| p.retain(id));
    }
}

/// Отпустить ссылку; разобранные пулы (и поднявшиеся за ними родители) забывают наблюдателя
/// давления. Можно звать под блокировками CSpace и таблицы объектов: ссылок на порт нет.
pub fn release(id: u32) {
    let Ok(id) = u16::try_from(id) else {
        return;
    };
    match frames::with_pools(|p| p.release(id)) {
        Ok(mask) => forget(mask),
        Err(e) => {
            // Ошибка учёта: пул с деньгами или объектами без ссылок. Он остаётся (лучше
            // удержание, чем деньги в никуда), сверка в конце покажет его.
            crate::kprintln!("пул {id}: разбор с несписанным ({e:?}) — пул удержан");
        }
    }
}

fn forget(mut mask: u32) {
    if mask == 0 {
        return;
    }
    PRESSURE.fetch_and(!mask, Ordering::AcqRel);
    while mask != 0 {
        let slot = mask.trailing_zeros() as usize;
        mask &= mask - 1;
        let w = TARGETS[slot].lock().take();
        if let Some(w) = w {
            port::detach(w);
        }
    }
}

/// Занять объект вида `kind` у пула `pool` (квота и ссылка на пул) — до слота. `NONE` — без
/// учёта. Квота исчерпана — `NO_RESOURCES`.
pub fn take(pool: u16, kind: Kind) -> Result<(), Error> {
    if pool == NONE {
        return Ok(());
    }
    frames::with_pools(|p| {
        // Поддерево завершается (ADR 062): новых процессов в нём нет — `BAD_STATE`.
        if kind == Kind::Process && p.dying(pool) {
            return Err(aid_mm::pool::PoolError::Dying);
        }
        p.charge_obj(pool, kind as usize)?;
        p.retain(pool)
    })
    .map_err(to_abi)
}

/// Пул `pool` или его предок завершается (ADR 062).
pub fn dying(pool: u16) -> bool {
    pool != NONE && frames::with_pools(|p| p.dying(pool))
}

/// Завершить пул (`PROCESS_TERMINATE` по пулу, ADR 062): пометить навсегда — в поддереве больше
/// не будет процессов и дочерних пулов — и вернуть маску процессов поддерева. Пометка и перебор
/// владельцев — под блокировкой учёта: процесс, привязанный до неё, — в маске, а привязанный после
/// откатит сам `process::create` (повторная проверка `dying` после `bind`).
pub fn terminate(id: u16) -> Result<u32, Error> {
    const _: () = assert!(crate::process::MAX_PROCESSES <= 32, "маска процессов — u32");
    frames::with_pools(|p| {
        p.mark_dying(id)?;
        let mut mask = 0u32;
        for pid in 0..crate::process::MAX_PROCESSES as u32 {
            let owner = of_process(pid);
            if owner != NONE && p.in_subtree(owner, id) {
                mask |= 1 << pid;
            }
        }
        Ok(mask)
    })
    .map_err(to_abi)
}

/// Вернуть занятое `take` (слот так и не занят или уже свободен от учёта).
pub fn untake(pool: u16, kind: Kind) {
    if pool == NONE {
        return;
    }
    let _ = frames::with_pools(|p| p.uncharge_obj(pool, kind as usize));
    release(u32::from(pool));
}

/// Слот `id` вида `kind` занят объектом пула `pool` (после `take`).
pub fn bind(kind: Kind, id: u32, pool: u16) {
    if pool == NONE {
        return;
    }
    if let Some(c) = owner_cell(kind, id) {
        c.store(pool + 1, Ordering::Release);
    }
}

/// Пул-владелец слота (`NONE` — нет).
pub fn owner(kind: Kind, id: u32) -> u16 {
    owner_cell(kind, id).map_or(NONE, |c| match c.load(Ordering::Acquire) {
        0 => NONE,
        v => v - 1,
    })
}

/// Пул процесса `pid`.
pub fn of_process(pid: u32) -> u16 {
    owner(Kind::Process, pid)
}

/// Квота снятого со слота владельца: вернуть пулу (`finish`) — когда слот уже свободен.
#[must_use]
pub struct Unbound {
    pool: u16,
    kind: Kind,
}

impl Unbound {
    /// Слот свободен: квота и ссылка — пулу.
    pub fn finish(self) {
        untake(self.pool, self.kind);
    }

    /// Номер пула-владельца + 1 (0 — нет) — чтобы отложить `finish` в поле объекта.
    pub fn into_raw(self) -> u16 {
        if self.pool == NONE { 0 } else { self.pool + 1 }
    }

    pub fn from_raw(kind: Kind, raw: u16) -> Unbound {
        Unbound {
            pool: if raw == 0 { NONE } else { raw - 1 },
            kind,
        }
    }
}

/// Слот уходит (звать до того, как он снова станет свободным): снять владельца. Квоту вернуть
/// (`Unbound::finish`) — после того, как слот станет свободным.
pub fn unbind(kind: Kind, id: u32) -> Unbound {
    let pool = owner_cell(kind, id).map_or(0, |c| c.swap(0, Ordering::AcqRel));
    Unbound::from_raw(kind, pool)
}

/// `take` вместе с деньгами `bytes` (объект памяти: страницы и узлы индекса) — одним шагом под
/// блокировкой кадров: всё или ничего. Денег нет — `NO_MEMORY`, квоты — `NO_RESOURCES`.
pub fn take_paid(pool: u16, kind: Kind, bytes: u64) -> Result<(), Error> {
    if pool == NONE {
        return Ok(());
    }
    let crossed = frames::with_pools(|p| {
        let crossed = p.charge(pool, bytes)?;
        if let Err(e) = p.charge_obj(pool, kind as usize).and_then(|()| p.retain(pool)) {
            let _ = p.uncharge(pool, bytes);
            return Err(e);
        }
        Ok(crossed)
    })
    .map_err(to_abi)?;
    if crossed {
        note_pressure(pool);
    }
    Ok(())
}

/// Вернуть занятое `take_paid` (кадры, если были, уже в пуле программ).
pub fn untake_paid(pool: u16, kind: Kind, bytes: u64) {
    refund(pool, bytes);
    untake(pool, kind);
}

/// Списать `bytes` с пула (фиксация страниц объекта, рост): `NO_MEMORY` у лимита.
pub fn charge(pool: u16, bytes: u64) -> Result<(), Error> {
    if pool == NONE || bytes == 0 {
        return Ok(());
    }
    frames::charge(pool, bytes).map_err(to_abi)
}

/// Вернуть `bytes` пулу (кадры за них уже в пуле программ). Больше списанного — ошибка учёта:
/// в журнал, сверка в конце её покажет.
pub fn refund(pool: u16, bytes: u64) {
    if pool == NONE || bytes == 0 {
        return;
    }
    if let Err(e) = frames::uncharge(pool, bytes) {
        crate::kprintln!("пул {pool}: возврат {bytes} байт не сошёлся ({e:?})");
    }
}

/// `take` и `bind` для объекта, чей слот выдаёт `create` (номер слота): квота — до слота,
/// отказ — возврат.
pub fn charged(
    pool: u16,
    kind: Kind,
    create: impl FnOnce() -> Result<u32, Error>,
) -> Result<u32, Error> {
    take(pool, kind)?;
    match create() {
        Ok(id) => {
            bind(kind, id, pool);
            Ok(id)
        }
        Err(e) => {
            untake(pool, kind);
            Err(e)
        }
    }
}

/// Дочерний пул (`POOL_CREATE`): лимит и квоты вырезаются у `parent`.
pub fn create(parent: u16, limit: u64, soft: u64, quota: [u32; KINDS]) -> Result<u16, Error> {
    let (id, crossed) =
        frames::with_pools(|p| p.create_child(parent, limit, soft, quota)).map_err(to_abi)?;
    if crossed {
        note_pressure(parent);
    }
    Ok(id)
}

/// Снимок пула.
pub fn info(id: u32) -> Result<Pool, Error> {
    let id = u16::try_from(id).map_err(|_| Error::BadState)?;
    frames::with_pools(|p| p.get(id).copied()).ok_or(Error::BadState)
}

/// Занятое пула перешло мягкий лимит: событие — в отложенной работе.
pub fn note_pressure(id: u16) {
    if usize::from(id) < MAX_POOLS {
        PRESSURE.fetch_or(1 << id, Ordering::AcqRel);
        cap::note_pending();
    }
}

/// Отложенная работа: события давления целям (без блокировок, конец вызова).
pub fn fire_pending() {
    let mut set = PRESSURE.swap(0, Ordering::AcqRel);
    while set != 0 {
        let slot = set.trailing_zeros() as usize;
        set &= set - 1;
        let used = frames::with_pools(|p| p.get(slot as u16).map(|p| p.used));
        let w = TARGETS[slot].lock();
        if let (Some(w), Some(used)) = (*w, used) {
            port::post(w, aid_abi::port::PRESSURE, used >> 10);
        }
    }
}

/// Цель событий давления пула `id` (`PORT_BIND`): наблюдатель порта. Ссылку на порт, взятую
/// привязкой (`port::attach`), пул не держит — отпускает сразу; прежний наблюдатель
/// отвязывается здесь же (вызывающему отпускать нечего). Занятое уже выше мягкого лимита —
/// пакет сразу.
pub fn watch(id: u32, target: Option<Target>) -> Result<Option<Target>, Error> {
    let slot = usize::try_from(id)
        .ok()
        .filter(|&s| s < MAX_POOLS)
        .ok_or(Error::BadState)?;
    let new = match target {
        None => None,
        Some(Target::Port(w)) => Some(w),
        Some(Target::Notify { .. }) => return Err(Error::WrongType),
    };
    let old = {
        let mut t = TARGETS[slot].lock();
        let old = core::mem::replace(&mut *t, new);
        let now =
            frames::with_pools(|p| p.get(slot as u16).filter(|p| p.pressure).map(|p| p.used));
        if let (Some(w), Some(used)) = (*t, now) {
            port::post(w, aid_abi::port::PRESSURE, used >> 10);
        }
        old
    };
    if let Some(w) = new {
        // Привязка держит порт вызывающего (`Held`), так что последней эта ссылка не бывает.
        port::release(w.port);
    }
    if let Some(w) = old {
        port::detach(w);
    }
    Ok(None)
}

/// Сверка в конце прогона (init вышел): живых пулов (должен остаться корень), занятое корнем
/// (кадры init уже вернулись — 0) и объектов, ещё числящихся за пулами, кроме слота процесса
/// `init` и его потоков (их разбор — после итогов) — 0.
pub fn sweep(init: u32) -> (usize, u64, usize) {
    let root = root();
    let (live, used) = frames::with_pools(|p| (p.live(), p.get(root).map_or(0, |r| r.used)));
    let mut objs = 0;
    for k in 0..KINDS - 1 {
        for id in 0..CAPACITY[k] {
            if OWNER[base(k) + id].load(Ordering::Acquire) == 0 {
                continue;
            }
            let mine = (k == Kind::Process as usize && id as u32 == init)
                || (k == Kind::Thread as usize
                    && thread::get(id as u32)
                        .is_some_and(|t| t.process.load(Ordering::Relaxed) == init));
            if !mine {
                objs += 1;
                crate::kprintln!(
                    "@aid:pool-leak kind={k} id={id} pool={}",
                    OWNER[base(k) + id].load(Ordering::Relaxed) - 1
                );
            }
        }
    }
    (live, used, objs)
}
