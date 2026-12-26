// SPDX-License-Identifier: Apache-2.0
//! Сроки и сон заявок. Отложенная уборка записей на домашнем ЦП.
#![forbid(unsafe_code)]

use super::{
    Cqe, Error, MAX_RINGS, Ordering, Origin, SLEEP_TIMERS, TimerId, Wait, Work, get, ipi, percore,
    timer, unwait, wake_waiters,
};

/// Аргумент таймера срока: кольцо (6 бит), младшие 26 бит поколения, номер заявки.
const VERSION_BITS: u32 = (1 << 26) - 1;
const _: () = assert!(MAX_RINGS <= 64);

pub(super) fn sleep_arg(o: Origin) -> u64 {
    (u64::from(o.ring) << 58) | (u64::from(o.version & VERSION_BITS) << 32) | u64::from(o.req)
}

/// Кольцо, младшие биты поколения и номер заявки из аргумента таймера.
fn sleep_of(arg: u64) -> (u32, u32, u32) {
    (
        (arg >> 58) as u32,
        (arg >> 32) as u32 & VERSION_BITS,
        arg as u32,
    )
}

/// Срок заявки вышел: завершение 0, если это всё ещё та заявка.
pub(super) fn on_sleep(_: TimerId, arg: u64) {
    // Запись вынута из очереди, чья бы заявка это ни была.
    SLEEP_TIMERS.fetch_sub(1, Ordering::Relaxed);
    let (ring, version, req) = sleep_of(arg);
    let Some(r) = get(ring) else {
        return;
    };
    let wake = {
        let mut g = r.inner.lock();
        if r.version.load(Ordering::Acquire) & VERSION_BITS != version {
            return;
        }
        let Some(i) = g.find(req).filter(|&i| g.pending[i].wait == Wait::Sleep) else {
            return;
        };
        let p = g.pending[i];
        g.post(&Cqe {
            user_data: p.user_data,
            status: 0,
            flags: 0,
            values: [0, 0],
        });
        g.retire(i, 0, [0, 0]);
        (p.deadline, !g.waiters.is_empty(), g.wake_poll(false))
    };
    let (deadline, wake, poke) = wake;
    if wake {
        wake_waiters(r);
    }
    if let Some(core) = poke {
        ipi::post(core, Work::Poll, ring);
    }
    if let Some(t) = deadline {
        drop_timer(ring, t);
    }
}

/// Срок заявки, только что вставшей ждать в подаче (её номер — `next_req`: подача у кольца
/// одна), через `ns`: таймер этого ЦП-ядра, по нему — последнее завершение `TIMED_OUT`.
/// Таймер не взвести — заявка кончается `NO_RESOURCES`, а не ждёт без срока.
pub(super) fn arm_deadline(id: u32, version: u32, pid: u32, ns: u64) {
    let Some(r) = get(id) else {
        return;
    };
    let req = {
        let g = r.inner.lock();
        match g.find(g.next_req) {
            Some(i) if r.version.load(Ordering::Relaxed) == version => g.pending[i].req,
            // Уже завершилась (сигнал или сообщение были) — срок не нужен.
            _ => return,
        }
    };
    let o = Origin {
        ring: id,
        version,
        req,
        user_data: 0,
    };
    let armed = percore::current_index().zip(timer::add_user(
        pid,
        ns,
        ns / 64,
        0,
        on_deadline,
        sleep_arg(o),
    ));
    let Some((core, tm)) = armed else {
        expire(id, version, req, Error::NoResources, false);
        return;
    };
    SLEEP_TIMERS.fetch_add(1, Ordering::Relaxed);
    // Сработать раньше записи таймер не может: IRQ этого ЦП-ядра замаскированы до выхода
    // из вызова. Заявка успела завершиться — запись снимается сразу (своё ЦП-ядро).
    let recorded = {
        let mut g = r.inner.lock();
        match g.find(req) {
            Some(i) if r.version.load(Ordering::Relaxed) == version => {
                g.pending[i].deadline = Some((core as u16, tm));
                true
            }
            _ => false,
        }
    };
    if !recorded && timer::cancel(tm) {
        SLEEP_TIMERS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Срок заявки вышел: последнее завершение `TIMED_OUT`, если это всё ещё та заявка.
fn on_deadline(_: TimerId, arg: u64) {
    // Запись вынута из очереди, чья бы заявка это ни была.
    SLEEP_TIMERS.fetch_sub(1, Ordering::Relaxed);
    let (ring, version, req) = sleep_of(arg);
    expire(ring, version, req, Error::TimedOut, true);
}

/// Заявка `req` кольца `ring` (поколение — младшие биты `version`) кончается ошибкой `e`:
/// как отмена — последнее завершение, снятие с объекта и таймеров. Доставляемая сейчас
/// заявка получит своё завершение без `MORE`. `fired` — запись срока уже вынута из очереди.
fn expire(ring: u32, version: u32, req: u32, e: Error, fired: bool) {
    let Some(r) = get(ring) else {
        return;
    };
    let (p, full, wake, poke) = {
        let mut g = r.inner.lock();
        let full = r.version.load(Ordering::Acquire);
        if full & VERSION_BITS != version & VERSION_BITS {
            return;
        }
        let Some(i) = g.find(req) else {
            return;
        };
        if fired {
            // Номер записи могут занять другие таймеры: снимать её больше нельзя.
            g.pending[i].deadline = None;
        }
        let p = g.pending[i];
        if p.busy {
            g.pending[i].cancelled = true;
            return;
        }
        g.post(&Cqe {
            user_data: p.user_data,
            status: e.status() as i32,
            flags: 0,
            values: [0, 0],
        });
        g.retire(i, e.status() as i32, [0, 0]);
        (p, full, !g.waiters.is_empty(), g.wake_poll(false))
    };
    if wake {
        wake_waiters(r);
    }
    if let Some(core) = poke {
        ipi::post(core, Work::Poll, ring);
    }
    // С объекта и из очередей таймеров — уже без блокировки кольца.
    let o = Origin {
        ring,
        version: full,
        req,
        user_data: p.user_data,
    };
    unwait(p.wait, p.on, o);
    for t in [p.timer, p.deadline].into_iter().flatten() {
        drop_timer(ring, t);
    }
}

/// Снять запись таймера срока: на своём ЦП-ядре — сразу, на чужом — просьбой подмести его
/// очередь. Без этого отменённые долгие сроки копились бы в очереди таймеров и съели квоту
/// программ на этом ЦП-ядре.
pub(super) fn drop_timer(ring: u32, (core, tm): (u16, TimerId)) {
    if percore::current_index() == Some(usize::from(core)) {
        if timer::cancel(tm) {
            SLEEP_TIMERS.fetch_sub(1, Ordering::Relaxed);
        }
    } else {
        ipi::post(usize::from(core), Work::RingSweep, ring);
    }
}

/// Просьба с другого ЦП-ядра: убрать из очереди этого ЦП-ядра записи сроков кольца `id`,
/// чьих заявок больше нет (отменены, кольцо разобрано).
pub fn sweep_timers(id: u32) {
    let n = timer::cancel_where(|&(callback, arg)| {
        let sleep = core::ptr::fn_addr_eq(callback, on_sleep as timer::Callback);
        let deadline = core::ptr::fn_addr_eq(callback, on_deadline as timer::Callback);
        (sleep || deadline) && sleep_of(arg).0 == id && !timer_alive(arg, deadline)
    });
    SLEEP_TIMERS.fetch_sub(n as u32, Ordering::Relaxed);
}

/// Заявка из аргумента таймера всё ещё ждёт этого таймера: сна или срока (`deadline`).
fn timer_alive(arg: u64, deadline: bool) -> bool {
    let (ring, version, req) = sleep_of(arg);
    get(ring).is_some_and(|r| {
        let g = r.inner.lock();
        r.version.load(Ordering::Acquire) & VERSION_BITS == version
            && g.find(req).is_some_and(|i| {
                let p = &g.pending[i];
                if deadline {
                    p.deadline.is_some()
                } else {
                    p.wait == Wait::Sleep
                }
            })
    })
}
