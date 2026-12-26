// SPDX-License-Identifier: Apache-2.0
//! Снятие потока домашним ЦП. Ссылка исполнения живёт до закрытия всех заёмов ожидания.
#![forbid(unsafe_code)]

#[cfg(debug_assertions)]
use super::smp;
use super::{
    CoreSched, Ents, KILLED, Ordering, State, Work, account, arch, cancel_replenish, homed_here,
    ipc, ipi, percore, process, process_alive, schedctx, thread, timer, wait, with,
};

/// Снять поток этого ЦП-ядра с очереди как завершённый. `false` — он уже не исполнялся.
fn retire(cs: &mut CoreSched, id: u32, code: i64, now: u64) -> bool {
    if cs.current == Some(id) {
        account(cs, now);
        cs.current = None;
        cs.stats.running.store(0, Ordering::Relaxed);
        if let Some(t) = cs.slice_timer.take() {
            timer::cancel(t);
        }
        // Таблицы процесса могут освободиться сразу после этого потока (он мог быть
        // последним): ЦП-ядро не должно обходить их даже спекулятивно.
        if cs.ttbr0 != 0 {
            arch::park_ttbr0();
            cs.ttbr0 = 0;
        }
    }
    if !thread::mark_dead(id, code) {
        return false;
    }
    cs.rq.dequeue(&mut Ents, id);
    if let Some(t) = thread::get(id) {
        cancel_replenish(t);
    }
    schedctx::unbind_thread(id);
    if cs.fp_owner == Some(id) {
        cs.fp_owner = None;
    }
    if let Some(core) = percore::current() {
        core.load.fetch_sub(1, Ordering::Relaxed);
    }
    true
}

/// Новых обращений к кадру больше нет. Если другой ЦП уже
/// забрал ожидание, он пришлёт Finish после своего последнего доступа.
/// Пока разбор отложен, живы и собственная ссылка, и учёт в процессе.
fn after_retire(id: u32) {
    if thread::get(id)
        .expect("снят несуществующий поток")
        .claims
        .close()
    {
        finish_thread(id);
    }
}

/// Единственный завершающий путь, всегда на домашнем ЦП без блокировок.
/// К этому моменту все Claimed и Readied отданы.
pub fn finish_thread(id: u32) {
    let t = thread::get(id).expect("завершение несуществующего потока");
    assert!(homed_here(id) && t.state() == State::Dead);
    let code = t.exit_code.load(Ordering::Acquire);
    ipc::server_died(id);
    crate::excmsg::forget_thread(id);
    let pid = t.process.load(Ordering::Relaxed);
    if t.ucb_va.load(Ordering::Relaxed) != 0 {
        ipc::release_thread(id);
    }
    crate::vm::work::cancel(id, pid);
    crate::vm::ucb::release(t, pid);
    thread::exited(id, code);
    // Время ЦП ушедшего потока — процессу (слот потока скоро достанется другому).
    process::add_cpu(pid, t.cpu_ns.load(Ordering::Relaxed));
    thread::release(id);
    process::thread_exited(pid, code);
}

/// Текущий поток завершается с кодом `code`.
pub fn exit_current(code: i64) {
    let now = arch::counter_relaxed();
    let retired = with(|cs| {
        let id = cs.current?;
        retire(cs, id, code, now).then_some(id)
    });
    if let Some(id) = retired {
        after_retire(id);
    }
}

/// Снять поток принудительно — на его домашнем ЦП-ядре, всегда позже, через набор
/// просьб (и на своём ЦП-ядре тоже): вызывающий может держать блокировки CSpace и
/// таблицы объектов, а снятие последнего потока разбирает процесс.
pub fn kill(id: u32) {
    if let Some(home) = thread::get(id).and_then(|t| t.home()) {
        ipi::post(home, Work::Kill, id);
    }
}

/// Просьба снять поток (из набора просьб). Снимают только потоки завершающихся
/// процессов: просьба для слота, уже отданного потоку живого процесса, устарела.
pub fn kill_requested(id: u32) {
    if homed_here(id) && !process_alive(id) {
        kill_local(id);
    }
}

/// Снять поток этого ЦП-ядра. Ждущий — сначала забрать из ожидания и убрать из очереди
/// объекта. Звать только в точке без блокировок: снятие последнего потока разбирает
/// процесс.
pub(super) fn kill_local(id: u32) {
    let claimed = ipc::cancel_wait(id);
    wait::cancel_timeout(id);
    let now = arch::counter_relaxed();
    let retired = with(|cs| retire(cs, id, KILLED, now));
    // claim_any держит поток, а через него процесс и квоту пула.
    // После снятия ожидания этот токен больше не нужен. При успехе
    // retire собственная ссылка потока жива вплоть до finish_thread.
    if let Some(c) = claimed {
        #[cfg(debug_assertions)]
        if retired
            && crate::bootargs::take_wait_handoff()
            && let Some(other) = (0..smp::table().count).find(|&i| {
                Some(i) != percore::current_index()
                    && percore::get(i).is_some_and(|p| p.online.load(Ordering::Acquire) != 0)
                    && percore::data_of(i).is_some()
            })
        {
            // Реальный токен сохраняется до закрытия входа. Прямой
            // вызов finish_thread здесь был бы преждевременным.
            after_retire(id);
            *REMOTE_WAIT.lock() = Some(c);
            ipi::post(other, Work::ReturnWait, 0);
            return;
        }
        wait::abandon(c);
    }
    if retired {
        after_retire(id);
    }
}

#[cfg(debug_assertions)]
static REMOTE_WAIT: crate::lock::SpinLock<Option<wait::Claimed>> = crate::lock::SpinLock::new(None);

/// Стенд: после возврата последнего токена Finish должен исполниться
/// на домашнем ЦП, а не в контексте этого обработчика.
#[cfg(debug_assertions)]
pub fn return_wait(_: u32) {
    let c = REMOTE_WAIT.lock().take().expect("нет переданного ожидания");
    let id = c.tid();
    let owner = thread::get(id)
        .and_then(|t| t.home())
        .expect("нет владельца");
    let peer = percore::current_index().expect("не задан номер ЦП");
    assert_ne!(peer, owner);
    crate::kprintln!("@aid:wait-handoff remote=1 thread={id} owner={owner} peer={peer}");
    wait::abandon(c);
}
