// SPDX-License-Identifier: Apache-2.0
//! Параметры EEVDF, списание бюджета SchedCtx, сроки среза и пополнения.
#![forbid(unsafe_code)]

use super::{
    APPLIED_DEFAULT, CoreSched, Ents, Ordering, Params, SLICE_TIMER_MIN_NS, TimerId, arch,
    effective_sc, enqueue_local, homed_here, percore, queued, runnable, schedctx, thread, timer,
    with,
};

/// Учесть время текущего потока до `now`.
pub(super) fn account(cs: &mut CoreSched, now: u64) {
    let Some(cur) = cs.current else {
        return;
    };
    let ns = timer::clock().ns(now.saturating_sub(cs.since));
    cs.since = now;
    if let Some(t) = thread::get(cur) {
        t.cpu_ns.fetch_add(ns, Ordering::Relaxed);
    }
    if cs.rq.charge(&mut Ents, cur, ns) {
        cs.need_resched = true;
    }
    let sc = effective_sc(cur);
    if sc != schedctx::NONE
        && queued(cur)
        && let Some(at) = schedctx::charge(sc, ns, now)
    {
        throttle(cs, cur, at, now);
    }
}

/// Бюджет исчерпан: снять поток с очереди до момента `at` (значение счётчика).
fn throttle(cs: &mut CoreSched, id: u32, at: u64, now: u64) {
    let Some(t) = thread::get(id) else {
        return;
    };
    cs.rq.dequeue(&mut Ents, id);
    cs.need_resched = true;
    percore::bump(&cs.stats.throttles);
    let arg = (u64::from(t.incarnation.load(Ordering::Relaxed)) << 32) | u64::from(id);
    if !arm_replenish(t, at, now, arg) && runnable(id) {
        // Очередь таймеров полна: пополнить сразу — честность хуже, но поток не потерян.
        cs.rq.enqueue(&mut Ents, id);
    }
}

/// Взвод и снятие — на домашнем ЦП-ядре при замаскированных IRQ.
fn arm_replenish(t: &thread::Tcb, at: u64, now: u64, arg: u64) -> bool {
    // Поток мог исчерпать одолженный бюджет до пополнения своего. У исполняемого
    // контекста один срок, оставшийся долг хранится в самом SchedCtx.
    cancel_replenish(t);
    let slack = at.saturating_sub(now) / 64;
    let Some(timer) = timer::add_at(timer::Class::Kernel, at, slack, 0, on_replenish, arg) else {
        return false;
    };
    t.replenish_timer.store(timer.0, Ordering::Release);
    true
}

/// Срок старого бюджета больше не нужен (смена параметров, отвязка или выход).
pub(super) fn cancel_replenish(t: &thread::Tcb) -> bool {
    let tm = t.replenish_timer.swap(0, Ordering::AcqRel);
    if tm == 0 {
        return false;
    }
    timer::cancel(TimerId(tm));
    true
}

fn applied_tag(sc: u32, version: u32) -> u64 {
    (u64::from(sc) << 32) | u64::from(version)
}

/// В `block_current` бюджет может закончиться уже после `wait::prepare`. Пополнение
/// снимает ограничение и у ждущего, а вернуть его в очередь вправе только пробуждение.
fn on_replenish(timer: TimerId, arg: u64) {
    let (id, incarnation) = (arg as u32, (arg >> 32) as u32);
    let Some(t) = thread::get(id) else {
        return;
    };
    if t.incarnation.load(Ordering::Relaxed) != incarnation
        || !homed_here(id)
        || t.replenish_timer
            .compare_exchange(timer.0, 0, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
    {
        return;
    }
    let sc = effective_sc(id);
    let now = arch::counter_relaxed();
    if let Some(ctx) = schedctx::get(sc)
        && t.applied.load(Ordering::Relaxed) == applied_tag(sc, ctx.version())
        && let Some(at) = schedctx::replenish(sc, now)
        && arm_replenish(t, at, now, arg)
    {
        return;
    }
    enqueue_local(id);
}

/// Самопроверка timers. Два независимых срока: пополнение бюджета наступило первым,
/// затем пришла запоздалая просьба Wake. До завершения сна его таймаут должен остаться.
pub fn check_blocked_replenish(id: u32, t: &thread::Tcb) -> Result<(), &'static str> {
    let sleep = timer::add(1_000_000_000, 0, 0, |_, _| {}).ok_or("нет таймера сна")?;
    let arg = (u64::from(t.incarnation.load(Ordering::Relaxed)) << 32) | u64::from(id);
    let now = arch::counter();
    if !arm_replenish(t, now + timer::clock().ticks(1_000_000), now, arg) {
        timer::cancel(sleep);
        return Err("нет таймера пополнения");
    }
    // У сервера мог остаться срок своего бюджета, когда закончился одолженный.
    // Старая запись должна освободиться, а её обработчик не вправе снять новую.
    let old = TimerId(t.replenish_timer.load(Ordering::Relaxed));
    if !arm_replenish(t, now + timer::clock().ticks(2_000_000), now, arg) {
        cancel_replenish(t);
        timer::cancel(sleep);
        return Err("не удалось заменить таймер пополнения");
    }
    t.wait_timer.store(sleep.0, Ordering::Relaxed);
    let tm = TimerId(t.replenish_timer.load(Ordering::Relaxed));
    let stale = timer::cancel(old);
    on_replenish(old, arg);
    let replaced = t.replenish_timer.load(Ordering::Relaxed) == tm.0;
    // Как в прерывании: сперва запись вынута из очереди, затем вызван обработчик.
    let removed = timer::cancel(tm);
    on_replenish(tm, arg);
    enqueue_local(id);
    let stuck = t.replenish_timer.swap(0, Ordering::AcqRel) != 0;
    let pending = t.wait_timer.swap(0, Ordering::Relaxed);
    let armed = timer::cancel(sleep);
    if stale {
        Err("при перевзводе остался старый срок пополнения")
    } else if !replaced {
        Err("запоздалое пополнение сняло новый срок")
    } else if !removed || stuck {
        Err("пополнение оставило ждущий поток без бюджета")
    } else if pending != sleep.0 || !armed {
        Err("пополнение или запоздалое пробуждение сняло таймаут сна")
    } else {
        Ok(())
    }
}

/// Применить к сущности параметры контекста потока. Ответ — сменилась ли их версия.
pub(super) fn sync_params(cs: &mut CoreSched, id: u32) -> bool {
    let Some(t) = thread::get(id) else {
        return false;
    };
    let sc = effective_sc(id);
    let (tag, p) = match schedctx::get(sc) {
        Some(ctx) => {
            let tag = applied_tag(sc, ctx.version());
            if tag == t.applied.load(Ordering::Relaxed) {
                return false;
            }
            let (p, version) = ctx.params();
            (applied_tag(sc, version), p)
        }
        None => (APPLIED_DEFAULT, Params::DEFAULT),
    };
    if tag == t.applied.load(Ordering::Relaxed) {
        return false;
    }
    cs.rq.reweight(&mut Ents, id, p.weight, p.slice_ns);
    t.applied.store(tag, Ordering::Relaxed);
    true
}

/// Таймер конца среза текущего потока — только если есть кому уступить, — или конца
/// его бюджета. Один готовый поток без бюджета — ноль прерываний таймера (9.8).
pub(super) fn arm_slice(cs: &mut CoreSched, cur: u32, now: u64) {
    if let Some(t) = cs.slice_timer.take() {
        timer::cancel(t);
    }
    let mut left = (cs.rq.len() > 1).then(|| cs.rq.slice_left_ns(&Ents, cur));
    if let Some(budget) = schedctx::budget_left_ns(effective_sc(cur), now) {
        left = Some(left.map_or(budget, |l| l.min(budget)));
    }
    if let Some(left) = left {
        let left = left.max(SLICE_TIMER_MIN_NS);
        cs.slice_timer = timer::add_class(timer::Class::Slice, left, left / 16, 0, on_slice_end, 0);
    }
}

fn on_slice_end(id: TimerId, _: u64) {
    with(|cs| {
        if cs.slice_timer == Some(id) {
            cs.slice_timer = None;
            cs.need_resched = true;
            percore::bump(&cs.stats.preemptions);
        }
    });
}
