// SPDX-License-Identifier: Apache-2.0
//! Подача заявок, выполнение цепочек и ожидание готовых завершений.
#![forbid(unsafe_code)]

use super::{
    Done, Error, Flow, Op, Ordering, Origin, Ring, SUBMITTING, Sqe, TABLE, Taken, TimerId, Work,
    abi, arm_deadline, get, ipi, percore, sched, thread, wait,
};

static EXTENDED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Проходы, в которых за последней обычной заявкой взято продолжение
/// уже опубликованной цепочки. Только одно увеличение на такой проход.
pub fn extended_passes() -> u64 {
    EXTENDED.load(Ordering::Relaxed)
}

/// Жёсткий предел клиента действует даже посреди UNDO. Предел одного
/// прохода разрешено пересечь только для уже придержанной цепочки.
const fn room(submitted: u32, requested: u64, entries: u32, holding: bool) -> bool {
    (submitted as u64) < requested && (submitted < entries || holding)
}

// Эта проверка не зависит от того, успел ли другой ЦП пополнить SQ.
const _: () = {
    let n = abi::ENTRIES_MAX;
    assert!(room(n - 1, u64::MAX, n, false));
    assert!(!room(n, u64::MAX, n, false));
    assert!(room(n, u64::MAX, n, true));
    assert!(!room(n, n as u64, n, true));
    assert!(!room(n + 1, u64::MAX, n, false));
};

/// `RING_ENTER` потоком `tid` процесса `pid`: подать до `to_submit` заявок и ждать, пока
/// в CQ не станет `min_complete` завершений (`timeout_ns` — 0 без таймаута). Вызывающий
/// держит ссылку на кольцо.
pub fn enter(
    id: u32,
    tid: u32,
    pid: u32,
    to_submit: u64,
    min_complete: u64,
    timeout_ns: u64,
) -> Result<Flow, Error> {
    let r = get(id).ok_or(Error::BadState)?;
    let need = u32::try_from(min_complete).map_err(|_| Error::InvalidArgs)?;
    // В режиме опроса заявки подаёт опрос: вход только будит его (если уснул) и ждёт.
    let (polled, wake) = {
        let mut g = r.inner.lock();
        if need > g.cq_cap() {
            return Err(Error::InvalidArgs);
        }
        (g.poll.is_some(), g.wake_poll(true))
    };
    if let Some(core) = wake {
        ipi::post(core, Work::Poll, id);
    }
    let submitted = if polled || to_submit == 0 {
        0
    } else {
        submit(r, id, pid, to_submit, None)?
    };
    let mut g = r.inner.lock();
    let avail = g.cq_used();
    let values = [u64::from(submitted), u64::from(avail)];
    if avail >= need {
        return Ok(Flow::done(0, values, 2));
    }
    if let Some(t) = thread::get(tid) {
        // Порог и число поданных: итог (x0–x2) запишет тот, кто разбудит.
        t.wait_key.store(
            (u64::from(submitted) << 32) | u64::from(need),
            Ordering::Relaxed,
        );
    }
    let seq = wait::prepare(tid, wait::RING, id);
    if timeout_ns > 0 && !wait::arm_timeout(tid, seq, timeout_ns, on_timeout) {
        // Срок не взвести — не ждать вовсе; поданные заявки всё равно сообщаются.
        wait::cancel(tid);
        return Ok(Flow::done(Error::NoResources.status(), values, 2));
    }
    g.waiters.push_back(tid);
    drop(g);
    sched::block_current(tid);
    Ok(Flow::Blocked)
}

/// Подать заявки: каждая — копия, разбор, та же операция, что системный вызов, и
/// завершение в CQ (у ждущей — позже). Подача останавливается, когда заявок нет, в CQ не
/// осталось места под новое завершение, на барьере `DRAIN` или на ждущем звене. Итог заявки
/// кладётся в CQ под той же блокировкой, под которой берётся следующая. Исход придержанной
/// цепочки (откат или фиксация) — без блокировки кольца, до следующей заявки; подача,
/// кончившаяся посреди такой цепочки, её откатывает. За раз — не больше `to_submit` и не
/// больше мест в SQ, даже если SQ всё время пополняют (общее кольцо, ADR 042): ядро не
/// подаёт без предела с замаскированными прерываниями. Цепочку, придержанную на границе мест
/// SQ, подача дорабатывает (не больше `CHAIN` звеньев: дальше — `NO_RESOURCES`). `poll` —
/// подачу ведёт опрос этого ЦП-ядра: кольцо отвязали — подача кончается на границе заявки.
pub(super) fn submit(
    r: &Ring,
    id: u32,
    pid: u32,
    to_submit: u64,
    poll: Option<usize>,
) -> Result<u32, Error> {
    let version = {
        let mut g = r.inner.lock();
        if g.submitting {
            return Err(Error::Busy);
        }
        g.submitting = true;
        g.poll_submit = poll.is_some();
        r.version.load(Ordering::Relaxed)
    };
    let core = percore::current_index();
    if let Some(c) = core {
        SUBMITTING[c].store(id + 1, Ordering::Relaxed);
    }
    let mut submitted = 0u32;
    let mut done: Option<Done> = None;
    let mut failure = None;
    let mut wake;
    loop {
        let (next, resolve) = {
            let mut g = r.inner.lock();
            let mut spare = 0;
            let mut resolve = done.take().and_then(|d| g.finish(d, &mut spare));
            wake = !g.waiters.is_empty();
            let mut next = None;
            if resolve.is_none() {
                let detached = poll.is_some_and(|c| g.poll.map(|p| usize::from(p.core)) != Some(c));
                // Оценка от post годится только здесь, под тем же
                // заёмом. При нехватке учтём новый сдвиг головы CQ.
                if room(submitted, to_submit, g.entries, g.holding)
                    && !detached
                    && (g.can_reserve(spare) || g.cq_room())
                {
                    match g.peek() {
                        // Барьер или ждущее звено: заявка остаётся в SQ, подача кончается.
                        Ok(Some(words)) if !g.may_take((words[0] >> 16) as u16) => {}
                        Ok(Some(words)) => {
                            if submitted == g.entries && poll.is_some() {
                                EXTENDED.fetch_add(1, Ordering::Relaxed);
                            }
                            next = Some(g.take(words));
                        }
                        Ok(None) => {}
                        Err(e) => failure = Some(e),
                    }
                }
                if next.is_none() && g.holding {
                    resolve = Some(g.stall());
                }
            }
            if next.is_none() && resolve.is_none() {
                g.submitting = false;
                g.poll_submit = false;
            }
            (next, resolve)
        };
        if let Some(res) = resolve {
            res.apply(r);
            crate::user::deferred_work();
            r.inner.lock().flush(res.rollback);
            continue;
        }
        let Some(taken) = next else {
            break;
        };
        submitted += 1;
        done = Some(execute(id, version, pid, &taken));
        // Отложенная работа операции — сразу, как после системного вызова.
        crate::user::deferred_work();
    }
    if let Some(c) = core {
        SUBMITTING[c].store(0, Ordering::Relaxed);
    }
    if wake {
        wake_waiters(r);
    }
    match failure {
        Some(e) if submitted == 0 => Err(e),
        _ => Ok(submitted),
    }
}

/// Исполнить заявку (без блокировки кольца).
fn execute(id: u32, version: u32, pid: u32, t: &Taken) -> Done {
    let words = &t.words;
    let flags = (words[0] >> 16) as u16;
    let deadline_us = (words[0] >> 32) as u32;
    let link = flags & abi::LINK != 0;
    let drain = flags & abi::DRAIN != 0;
    // Многократная заявка не кончается сама — барьер на ней ждал бы вечно.
    let conflict = drain && flags & abi::MULTISHOT != 0;
    let user_data = words[1];
    let origin = Origin {
        ring: id,
        version,
        req: 0,
        user_data,
    };
    let op = match (t.forced, Sqe::from_words(words)) {
        (Some(e), _) => Op::fail(e),
        (None, Some(sqe)) if flags & !abi::FLAGS == 0 && !conflict => {
            crate::user::ring_op(pid, origin, &sqe, t.may_wait)
        }
        _ => Op::fail(Error::InvalidArgs),
    };
    let outcome = match op {
        Op::Done(status, values) => Some((status, values)),
        Op::Wait(timeout_ns) => {
            // Заявка встала ждать (после своего `add`): ей — срок, свой или операции,
            // какой раньше.
            let ns = match (u64::from(deadline_us) * 1000, timeout_ns) {
                (0, t) | (t, 0) => t,
                (a, b) => a.min(b),
            };
            if ns != 0 {
                arm_deadline(id, version, pid, ns);
            }
            None
        }
    };
    Done {
        user_data,
        link,
        drain,
        pos: t.pos,
        outcome,
    }
}

/// Сколько завершений ждёт поток.
fn need_of(t: u32) -> u32 {
    thread::get(t).map_or(0, |t| t.wait_key.load(Ordering::Relaxed) as u32)
}

/// Заявок, поданных входом ждущего потока `t` (старшая половина `Tcb::wait_key`).
pub(super) fn submitted_of(t: u32) -> u64 {
    thread::get(t).map_or(0, |t| t.wait_key.load(Ordering::Relaxed) >> 32)
}

/// Разбудить потоки, дождавшиеся своего числа завершений.
pub(super) fn wake_waiters(r: &Ring) {
    loop {
        let woken = {
            let mut g = r.inner.lock();
            let avail = g.cq_used();
            g.waiters
                .take_claim(|t| {
                    if need_of(t) <= avail {
                        wait::claim(t, wait::RING)
                    } else {
                        None
                    }
                })
                .map(|c| (c, avail))
        };
        let Some((mut c, avail)) = woken else {
            return;
        };
        let submitted = submitted_of(c.tid());
        c.set_result(0, &[submitted, u64::from(avail)]);
        wait::finish(c);
    }
}

fn on_timeout(timer: TimerId, arg: u64) {
    let (tid, seq) = (arg as u32, (arg >> 32) as u32);
    wait::timeout_fired(tid, timer);
    let Some(t) = thread::get(tid) else {
        return;
    };
    let Some(mut c) = wait::claim_link(wait::Link::new(tid, seq), wait::RING) else {
        return;
    };
    let avail = TABLE
        .get(t.blocked_on.load(Ordering::Relaxed) as usize)
        .map_or(0, |r| {
            let mut g = r.inner.lock();
            g.waiters.remove(tid);
            g.cq_used()
        });
    let submitted = submitted_of(tid);
    c.set_result(Error::TimedOut.status(), &[submitted, u64::from(avail)]);
    wait::finish(c);
}
