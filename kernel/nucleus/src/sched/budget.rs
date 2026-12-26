// SPDX-License-Identifier: Apache-2.0
//! Параметры EEVDF, списание бюджета SchedCtx, сроки среза и пополнения.
#![forbid(unsafe_code)]

use super::{
    APPLIED_DEFAULT, CoreSched, Ents, Ordering, Params, SLICE_TIMER_MIN_NS, TimerId, arch,
    effective_sc, enqueue_local, homed_here, percore, queued, schedctx, thread, timer, with,
};
use aid_time::replenish::Alarm;

/// Списать с сущности время исполнения и работу ядра с её запросом.
/// IRQ оплачивается отдельно. Фактические интервалы EL0 записывает
/// `metrics::from_user`, в том числе при каждой прямой передаче IPC.
pub(super) fn account(cs: &mut CoreSched, now: u64) {
    let Some(cur) = cs.current else {
        return;
    };
    let irq = cs.stats.runtime.irq_ticks(now);
    let ticks = now
        .saturating_sub(cs.since)
        .saturating_sub(irq.saturating_sub(cs.irq_since));
    let ns = timer::clock().ns(ticks);
    cs.since = now;
    cs.irq_since = irq;
    if cs.rq.charge(&mut Ents, cur, ns) {
        cs.need_resched = true;
    }
    // `wait::ready` уже мог снять REPLY у клиента. Контекст завершившегося
    // отрезка остаётся у сущности до возврата места.
    if queued(cur)
        && let Some(t) = thread::get(cur)
        && let Some(at) = schedctx::charge(t.applied.load(Ordering::Relaxed), ns, now)
    {
        throttle(cs, cur, at);
    }
}

/// Бюджет исчерпан: снять поток с очереди до момента `at` (значение счётчика).
fn throttle(cs: &mut CoreSched, id: u32, at: u64) {
    let Some(t) = thread::get(id) else {
        return;
    };
    cs.rq.dequeue(&mut Ents, id);
    cs.need_resched = true;
    percore::bump(&cs.stats.throttles);
    arm_replenish(id, t, at);
}

/// Взвод и снятие — на домашнем ЦП-ядре при замаскированных IRQ.
fn arm_replenish(id: u32, t: &thread::Tcb, at: u64) {
    // Поток мог исчерпать одолженный бюджет до пополнения своего. У исполняемого
    // контекста один срок, оставшийся долг хранится в самом SchedCtx.
    let timer = timer::set_budget(id, t.incarnation.load(Ordering::Relaxed), at);
    t.replenish_timer.store(timer.0, Ordering::Release);
}

/// Срок старого бюджета больше не нужен (смена параметров, отвязка или выход).
pub(super) fn cancel_replenish(id: u32, t: &thread::Tcb) -> bool {
    let tm = t.replenish_timer.swap(0, Ordering::AcqRel);
    if tm == 0 {
        return false;
    }
    let removed = timer::cancel_budget(id, TimerId(tm));
    debug_assert!(removed, "отменяемый срок бюджета отсутствует");
    true
}

/// В `block_current` бюджет может закончиться уже после `wait::prepare`. Пополнение
/// снимает ограничение и у ждущего, а вернуть его в очередь вправе только пробуждение.
pub fn on_replenish(alarm: Alarm) {
    let Alarm {
        slot: id,
        incarnation,
        id: timer,
        ..
    } = alarm;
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
        && t.applied.load(Ordering::Relaxed) == schedctx::tag(sc, ctx.version())
        && let Some(at) = schedctx::replenish(t.applied.load(Ordering::Relaxed), now)
    {
        arm_replenish(id, t, at);
        return;
    }
    enqueue_local(id);
}

/// Самопроверка timers. Два независимых срока: пополнение бюджета наступило первым,
/// затем пришла запоздалая просьба Wake. До завершения сна его таймаут должен остаться.
pub fn check_blocked_replenish(id: u32, t: &thread::Tcb) -> Result<(), &'static str> {
    let sleep = timer::add(1_000_000_000, 0, 0, |_, _| {}).ok_or("нет таймера сна")?;
    t.wait_timer.store(sleep.0, Ordering::Relaxed);
    let result = timer::check_full(|| check_replace(id, t));
    let pending = t.wait_timer.swap(0, Ordering::Relaxed);
    let armed = timer::cancel(sleep);
    if pending != sleep.0 || !armed {
        return Err("пополнение или запоздалое пробуждение сняло таймаут сна");
    }
    result
}

fn check_replace(id: u32, t: &thread::Tcb) -> Result<(), &'static str> {
    let incarnation = t.incarnation.load(Ordering::Relaxed);
    let now = arch::counter();
    let first = now + timer::clock().ticks(1_000_000);
    let second = now + timer::clock().ticks(2_000_000);
    arm_replenish(id, t, first);
    // У сервера мог остаться срок своего бюджета, когда закончился одолженный.
    // Старая запись должна освободиться, а её обработчик не вправе снять новую.
    let old = TimerId(t.replenish_timer.load(Ordering::Relaxed));
    arm_replenish(id, t, second);
    let tm = TimerId(t.replenish_timer.load(Ordering::Relaxed));
    let stale = timer::cancel_budget(id, old);
    on_replenish(Alarm {
        at: first,
        slot: id,
        incarnation,
        id: old,
    });
    on_replenish(Alarm {
        at: second,
        slot: id,
        incarnation: incarnation.wrapping_sub(1),
        id: tm,
    });
    let replaced = t.replenish_timer.load(Ordering::Relaxed) == tm.0;
    // Как в прерывании: сперва запись вынута из очереди, затем вызван обработчик.
    let removed = timer::cancel_budget(id, tm);
    on_replenish(Alarm {
        at: second,
        slot: id,
        incarnation,
        id: tm,
    });
    enqueue_local(id);
    let stuck = t.replenish_timer.swap(0, Ordering::AcqRel) != 0;
    if stale {
        Err("при перевзводе остался старый срок пополнения")
    } else if !replaced {
        Err("запоздалое пополнение сняло новый срок")
    } else if !removed || stuck {
        Err("пополнение оставило ждущий поток без бюджета")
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
            let tag = schedctx::tag(sc, ctx.version());
            if tag == t.applied.load(Ordering::Relaxed) {
                return false;
            }
            let (p, version) = ctx.params();
            (schedctx::tag(sc, version), p)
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

/// Если сервер отдал заём и снова использует свою сущность, его
/// прежний долг всё ещё действует. При передаче исчерпанного контекста
/// получатель тоже обязан дождаться пополнения.
pub(super) fn enqueue(cs: &mut CoreSched, id: u32, now: u64) -> bool {
    let Some(t) = thread::get(id) else {
        return false;
    };
    if sync_params(cs, id) {
        cancel_replenish(id, t);
    }
    if t.replenish_timer.load(Ordering::Acquire) != 0 || queued(id) {
        return false;
    }
    if let Some(at) = schedctx::replenish(t.applied.load(Ordering::Relaxed), now) {
        arm_replenish(id, t, at);
        return false;
    }
    cs.rq.enqueue(&mut Ents, id)
}

/// Таймер конца среза текущего потока — только если есть кому уступить, — или конца
/// его бюджета. Один готовый поток без бюджета — ноль прерываний таймера (9.8).
pub(super) fn arm_slice(cs: &mut CoreSched, cur: u32, now: u64) {
    if let Some(t) = cs.slice_timer.take() {
        timer::cancel(t);
    }
    let mut left = (cs.rq.len() > 1).then(|| cs.rq.slice_left_ns(&Ents, cur));
    if let Some(t) = thread::get(cur)
        && let Some(budget) = schedctx::budget_left_ns(t.applied.load(Ordering::Relaxed), now)
    {
        left = Some(left.map_or(budget, |l| l.min(budget)));
    }
    if let Some(left) = left {
        let left = left.max(SLICE_TIMER_MIN_NS);
        let id = timer::add_class(timer::Class::Slice, left, left / 16, 0, on_slice_end, 0)
            .expect("потерян резерв таймера среза");
        cs.slice_timer = Some(id);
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
