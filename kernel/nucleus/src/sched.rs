// SPDX-License-Identifier: Apache-2.0
//! Планировщик (раздел 9, веха M2.3): своя очередь EEVDF у каждого ЦП-ядра, без тика.
//! Вытеснение — по концу среза (таймер ставится, только если есть кому уступить, 9.8)
//! или когда новый поток подходит и его дедлайн раньше.
//!
//! Ядро событийное (6.1): потоки переключаются на выходе в EL0 — обработчик исключения
//! возвращает кадр потока, в который вернуться. Без готовых потоков ЦП-ядро уходит в
//! простой. Очередь ЦП-ядра трогает только оно само; поток с другого ЦП-ядра ставится
//! в очередь сообщением в почтовый ящик (9.9). Потоки не мигрируют: домашнее ЦП-ядро
//! выбирается при запуске (балансировка — веха M4).
//!
//! FP/SIMD (6.5) — лениво: регистры принадлежат «владельцу» ЦП-ядра; чужой поток
//! ловится при первом обращении, и только тогда состояние меняется местами.
//!
//! Контекст планирования потока (9.4) задаёт вес, срез и бюджет за период. Параметры
//! сверяются по версии при постановке в очередь и переключении; исчерпавший бюджет поток
//! снимается с очереди до пополнения (таймер на его ЦП-ядре).
//!
//! Быстрый путь IPC (11.1, 6.4): клиент и сервер на одном ЦП-ядре — сервер встаёт на
//! место клиента в очереди (`RunQueue::transfer`) и исполняется сразу, на его сущности
//! и его контексте планирования; с ответом место возвращается. Очередь не перебирается.

use core::sync::atomic::Ordering;

use aid_sched::{Entity, RunQueue, Store};
use aid_time::TimerId;

use crate::arch::{self, TrapFrame};
use crate::ipi::{self, Work};
use crate::schedctx::{self, Params};
use crate::thread::{self, APPLIED_DEFAULT, State};
use crate::{ipc, percore, process, smp, timer, wait};

/// Таймер среза не короче этого: меньше — дороже самого переключения.
const SLICE_TIMER_MIN_NS: u64 = 50_000;
/// Код завершения потока, снятого принудительно.
pub const KILLED: i64 = -9;

pub struct CoreSched {
    /// Счётчики своего ЦП-ядра.
    stats: &'static percore::PerCore,
    rq: RunQueue,
    /// Поток, исполняемый этим ЦП-ядром (или последним ушедший отсюда в EL0).
    current: Option<u32>,
    /// Значение счётчика, с которого `current` исполняется.
    since: u64,
    need_resched: bool,
    slice_timer: Option<TimerId>,
    /// Чьи значения сейчас в регистрах FP/SIMD.
    fp_owner: Option<u32>,
    /// FP/SIMD для EL0 сейчас разрешён (`None` — ещё не знаем): CPACR пишется, только
    /// когда меняется.
    fp_on: Option<bool>,
    /// Загруженный TTBR0 (с ASID); 0 — никакого.
    ttbr0: u64,
    /// Кого исполнить следующим, минуя выбор (быстрый путь IPC).
    hint: Option<u32>,
}

impl CoreSched {
    pub const fn new(stats: &'static percore::PerCore) -> CoreSched {
        CoreSched {
            stats,
            rq: RunQueue::new(),
            current: None,
            since: 0,
            need_resched: false,
            slice_timer: None,
            fp_owner: None,
            fp_on: None,
            ttbr0: 0,
            hint: None,
        }
    }
}

/// Счётчики планировщика с загрузки.
pub struct Stats {
    pub switches: u64,
    /// Перепланирований по таймеру: конец среза или бюджета.
    pub preemptions: u64,
    pub fp_switches: u64,
    /// Сколько раз поток снят до пополнения бюджета.
    pub throttles: u64,
}

pub fn stats() -> Stats {
    Stats {
        switches: percore::total(|c| &c.switches) + percore::total(|c| &c.ipc_fast),
        preemptions: percore::total(|c| &c.preemptions),
        fp_switches: percore::total(|c| &c.fp_switches),
        throttles: percore::total(|c| &c.throttles),
    }
}

/// Сущности планирования — в TCB потоков.
struct Ents;

impl Store for Ents {
    fn entity(&self, id: u32) -> &Entity {
        // SAFETY: в очереди ЦП-ядра только его потоки, а Ents живёт внутри CoreLocal
        // планировщика: изменяемых ссылок на сущность, пока жива эта, нет (заём Ents).
        unsafe { thread::entity(id) }
    }

    fn entity_mut(&mut self, id: u32) -> &mut Entity {
        // SAFETY: как выше; `&mut self` исключает другие ссылки через Ents.
        unsafe { thread::entity_mut(id) }
    }
}

fn with<R>(f: impl FnOnce(&mut CoreSched) -> R) -> R {
    percore::data().sched.with(f)
}

fn runnable(id: u32) -> bool {
    thread::get(id).is_some_and(|t| t.state() == State::Runnable)
}

/// Стоит в очереди этого ЦП-ядра (готов и не снят до пополнения бюджета).
fn queued(id: u32) -> bool {
    Ents.entity(id).is_queued()
}

fn process_alive(id: u32) -> bool {
    thread::get(id).is_some_and(|t| process::is_alive(t.process.load(Ordering::Relaxed)))
}

/// Поток живёт на этом ЦП-ядре. Просьба из набора могла устареть: слот потока успели
/// освободить и отдать новому потоку — возможно, с другим домашним ЦП-ядром, и тогда
/// чужую сущность нельзя трогать в своей очереди.
fn homed_here(id: u32) -> bool {
    let me = percore::current_index();
    me.is_some() && thread::get(id).and_then(|t| t.home()) == me
}

/// Контекст планирования, на котором поток исполняется: у сервера на быстром пути IPC —
/// контекст клиента.
fn effective_sc(id: u32) -> u32 {
    let Some(t) = thread::get(id) else {
        return schedctx::NONE;
    };
    // Одолженный контекст — пока клиент всё в том же ожидании ответа: снятый клиент (и
    // поток, занявший его слот) свой контекст больше не одалживает.
    let donor = wait::Link(t.donor.load(Ordering::Acquire));
    if wait::is_waiting(donor, wait::REPLY) {
        thread::get(donor.tid()).map_or(schedctx::NONE, |d| d.sc.load(Ordering::Acquire))
    } else {
        t.sc.load(Ordering::Acquire)
    }
}

/// Текущий поток этого ЦП-ядра.
pub fn current() -> Option<u32> {
    with(|cs| cs.current)
}

/// Адресное пространство `ttbr0` разбирается: если оно загружено на этом ЦП-ядре —
/// отключить обходы по нему.
pub fn forget_ttbr0(ttbr0: u64) {
    with(|cs| {
        if cs.ttbr0 == ttbr0 {
            arch::park_ttbr0();
            cs.ttbr0 = 0;
        }
    });
}

/// Стоит ли поток этого ЦП-ядра в очереди.
pub fn is_queued(id: u32) -> bool {
    with(|_| queued(id))
}

/// Учесть время текущего потока до `now`.
fn account(cs: &mut CoreSched, now: u64) {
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
fn cancel_replenish(t: &thread::Tcb) -> bool {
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
fn sync_params(cs: &mut CoreSched, id: u32) -> bool {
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
fn arm_slice(cs: &mut CoreSched, cur: u32, now: u64) {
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

/// Войти в поток `next` на этом ЦП-ядре: адресное пространство и FP для EL0 (стек ядра
/// у потока задан при запуске). Системные регистры пишутся, только если меняются, и без
/// ISB: их синхронизирует ERET.
#[inline(always)]
fn enter(cs: &mut CoreSched, next: u32) -> *mut TrapFrame {
    if cs.current != Some(next) {
        cs.current = Some(next);
        cs.stats.running.store(next.wrapping_add(1), Ordering::Relaxed);
        let ttbr0 = thread::get(next).map_or(0, |t| t.ttbr0.load(Ordering::Relaxed));
        if ttbr0 != cs.ttbr0 {
            // ASID в TTBR0: TLB другого процесса не сбрасывается. Если обходы по TTBR0
            // были запрещены (простой, разбор процесса), разрешить их можно только после
            // записи нового корня — это делает set_user_ttbr0.
            if cs.ttbr0 == 0 {
                arch::set_user_ttbr0(ttbr0);
            } else {
                arch::switch_user_ttbr0(ttbr0);
            }
            cs.ttbr0 = ttbr0;
        }
    }
    let fp = cs.fp_owner == Some(next);
    if cs.fp_on != Some(fp) {
        arch::fp_el0(fp);
        cs.fp_on = Some(fp);
    }
    thread::frame_ptr(next)
}

/// Сделать `next` текущим: параметры контекста, таймер среза, адресное пространство, FP.
/// При передаче места (`handoff`, `rearm` = false) таймер среза остаётся: сущность та же.
fn switch_to(cs: &mut CoreSched, next: u32, now: u64, rearm: bool) -> *mut TrapFrame {
    // Стек ядра исчерпан — паника здесь, а не тихая порча соседних кадров дальше.
    percore::check_stack_end();
    if cs.current != Some(next) {
        percore::bump(&cs.stats.switches);
        // Причина: 1 — выбор планировщика, 0 — передача места (IPC, `handoff`).
        let prev = cs.current.unwrap_or(0);
        crate::trace::trace!(sched::switch { prev, next, reason: u8::from(rearm) });
    }
    cs.since = now;
    sync_params(cs, next);
    if rearm || cs.slice_timer.is_none() {
        arm_slice(cs, next, now);
    }
    enter(cs, next)
}

/// Быстрый путь IPC (11.1, 6.4) держит планировщик своего ЦП-ядра от начала до
/// переключения: текущий поток известен без поиска, ждущее вытеснение видно сразу (тогда
/// путь не начинается), а готовый получатель встаёт на место текущего без выбора
/// следующего. Под заёмом планировщик не зовётся; блокировки объектов брать можно
/// (порядок «планировщик → объект»).
pub struct Direct {
    cs: percore::LocalMut<'static, CoreSched>,
    me: u32,
}

/// Начать быстрый путь для исключения с кадром `frame`: его поток — текущий, и
/// переключиться можно сразу. `None` — обычный путь. IRQ замаскированы (вход в
/// исключение из EL0).
#[inline(always)]
pub fn begin_direct(here: percore::Here, frame: *const TrapFrame) -> Option<Direct> {
    let cs = percore::data_of(here.index())?.sched.borrow_masked(here);
    let me = cs.current?;
    if cs.need_resched || thread::frame_ptr(me).cast_const() != frame {
        return None;
    }
    Some(Direct { cs, me })
}

impl Direct {
    /// Текущий поток.
    pub fn me(&self) -> u32 {
        self.me
    }

    /// Готовый `to` (вне очереди) встаёт на место текущего и исполняется сразу — без
    /// выбора следующего и без учёта времени: сущность планирования и контекст те же,
    /// накопленное время доучтётся при следующем учёте. `donor` — как у `handoff`. Если
    /// так нельзя (текущий не в очереди), передача места идёт обычным порядком, и
    /// следующего выбирает планировщик — с теми же итогами.
    #[inline(always)]
    pub fn switch(mut self, to: u32, donor: Option<wait::Link>) -> *mut TrapFrame {
        let from = self.me;
        if let Some(frame) = direct(&mut self.cs, from, to, donor) {
            return frame;
        }
        // Заём отпускается до `handoff`: тот берёт планировщик снова.
        drop(self);
        handoff(from, to, donor);
        next_frame()
    }
}

/// Передать место текущего `from` готовому `to` и войти в `to`, если можно сразу.
#[inline(always)]
fn direct(
    cs: &mut CoreSched,
    from: u32,
    to: u32,
    donor: Option<wait::Link>,
) -> Option<*mut TrapFrame> {
    let (f, t) = (thread::get(from)?, thread::get(to)?);
    if !cs.rq.transfer(&mut Ents, from, to) {
        return None;
    }
    t.applied
        .store(f.applied.load(Ordering::Relaxed), Ordering::Relaxed);
    if let Some(link) = donor {
        t.donor.store(link.0, Ordering::Release);
    } else {
        f.donor.store(wait::Link::NONE.0, Ordering::Release);
        f.applied.store(APPLIED_DEFAULT - 1, Ordering::Relaxed);
    }
    percore::bump(&cs.stats.ipc_fast);
    Some(enter(cs, to))
}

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
fn kill_local(id: u32) {
    let claimed = ipc::cancel_wait(id);
    wait::cancel_timeout(id);
    let now = arch::counter_relaxed();
    let retired = with(|cs| retire(cs, id, KILLED, now));
    // claim_any держит поток, а через него процесс и квоту пула.
    // После снятия ожидания этот токен больше не нужен. При успехе
    // retire собственная ссылка потока жива вплоть до finish_thread.
    if let Some(c) = claimed {
        #[cfg(debug_assertions)]
        if retired && crate::bootargs::take_wait_handoff()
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
    let owner = thread::get(id).and_then(|t| t.home()).expect("нет владельца");
    let peer = percore::current_index().expect("не задан номер ЦП");
    assert_ne!(peer, owner);
    crate::kprintln!("@aid:wait-handoff remote=1 thread={id} owner={owner} peer={peer}");
    wait::abandon(c);
}

/// Текущий поток ушёл в ожидание (вид уже записан под блокировкой объекта): снять его
/// с очереди. Разбудят его `wait::finish` и `wake`.
pub fn block_current(id: u32) {
    let now = arch::counter_relaxed();
    with(|cs| {
        account(cs, now);
        cs.rq.dequeue(&mut Ents, id);
        cs.need_resched = true;
    });
}

/// Быстрый путь IPC на одном ЦП-ядре: готовый `to` встаёт на место текущего `from` в
/// очереди и исполняется сразу. `donor` — ожидание ответа `from`, на контексте которого
/// `to` исполняется (вызов); `None` — место возвращается владельцу (ответ). `false` —
/// передать не вышло (`from` не в очереди): тогда `to` ставится в очередь обычным порядком.
pub fn handoff(from: u32, to: u32, donor: Option<wait::Link>) -> bool {
    let now = arch::counter_relaxed();
    with(|cs| {
        account(cs, now);
        let (Some(f), Some(t)) = (thread::get(from), thread::get(to)) else {
            return false;
        };
        if !cs.rq.transfer(&mut Ents, from, to) {
            cs.rq.dequeue(&mut Ents, from);
            sync_params(cs, to);
            cs.rq.enqueue(&mut Ents, to);
            cs.need_resched = true;
            return false;
        }
        // Параметры сущности теперь те, что применялись у `from`.
        t.applied
            .store(f.applied.load(Ordering::Relaxed), Ordering::Relaxed);
        if let Some(link) = donor {
            t.donor.store(link.0, Ordering::Release);
        } else {
            f.donor.store(wait::Link::NONE.0, Ordering::Release);
            // У сервера своя сущность снова «неизвестна»: при следующей постановке в
            // очередь — свои параметры.
            f.applied.store(APPLIED_DEFAULT - 1, Ordering::Relaxed);
        }
        cs.hint = Some(to);
        cs.need_resched = true;
        true
    })
}

/// Выбрать домашнее ЦП-ядро нового потока: наименее нагруженное в сети; при равенстве —
/// ближайшее после текущего, чтобы потоки расходились по ЦП-ядрам. ЦП-ядра, опрашивающие
/// кольца, — только если других нет (11.4).
fn place() -> usize {
    let me = percore::current_index().unwrap_or(0);
    let n = smp::table().count.clamp(1, smp::MAX_CORES);
    let mut best: Option<(bool, u32, usize)> = None;
    for k in 1..=n {
        let i = (me + k) % n;
        let Some(core) = percore::get(i) else {
            continue;
        };
        if core.online.load(Ordering::Acquire) == 0 || percore::data_of(i).is_none() {
            continue;
        }
        let key = (crate::ring::polling(i), core.load.load(Ordering::Relaxed));
        if best.is_none_or(|(p, l, _)| key < (p, l)) {
            best = Some((key.0, key.1, i));
        }
    }
    best.map_or(me, |(_, _, i)| i)
}

/// Запустить новый поток; `false` — он уже запущен или его процесс завершается. Звать без
/// блокировок: проигравший запуск снимает учёт и может разобрать процесс.
pub fn start(id: u32) -> bool {
    let Some(t) = thread::get(id) else {
        return false;
    };
    let pid = t.process.load(Ordering::Relaxed);
    // ЦП-ядро из контекста планирования, если оно в сети; иначе — по нагрузке.
    let home = schedctx::core_of(id)
        .filter(|&c| percore::get(c).is_some_and(|core| core.online.load(Ordering::Acquire) != 0))
        .filter(|&c| percore::data_of(c).is_some())
        .unwrap_or_else(place);
    let Some(core) = percore::get(home) else {
        return false;
    };
    let Some((_, kstack)) = core.stack() else {
        return false;
    };
    // Сначала учёт в процессе, потом исполняемость: снятие процесса (перебор потоков) и
    // разбор (последний поток) видят только учтённые потоки.
    if !process::add_thread(pid) {
        return false;
    }
    // Снятие может начаться сразу после публикации Runnable.
    core.load.fetch_add(1, Ordering::Relaxed);
    if !thread::mark_started(id, home, kstack as u64) {
        core.load.fetch_sub(1, Ordering::Relaxed);
        process::drop_thread(pid);
        return false;
    }
    wake(id);
    // Процесс начали снимать, пока поток запускался: перебор его мог не застать. Проверка —
    // под блокировкой процесса, упорядоченно со снятием.
    if !process::alive_after_start(pid) {
        kill(id);
    }
    true
}

/// Готовый поток — в очередь его домашнего ЦП-ядра.
pub fn wake(id: u32) {
    let Some(home) = thread::get(id).and_then(|t| t.home()) else {
        return;
    };
    if Some(home) == percore::current_index() {
        enqueue_local(id);
    } else {
        ipi::post(home, Work::Wake, id);
    }
}

/// Поставить поток этого ЦП-ядра в очередь.
pub fn enqueue_local(id: u32) {
    // Запоздалый Wake (или пополнение бюджета во сне) не снимает таймаут нового ожидания.
    if !homed_here(id) || !runnable(id) {
        return;
    }
    // Поток вернулся из ожидания: его таймаут больше не нужен.
    wait::cancel_timeout(id);
    let now = arch::counter_relaxed();
    with(|cs| {
        account(cs, now);
        if thread::get(id).is_none_or(|t| t.replenish_timer.load(Ordering::Acquire) != 0) {
            return;
        }
        sync_params(cs, id);
        if !cs.rq.enqueue(&mut Ents, id) {
            return;
        }
        match cs.current.filter(|&c| runnable(c) && queued(c)) {
            Some(cur) => {
                if cs.rq.preempts(&Ents, id, cur) {
                    cs.need_resched = true;
                } else if cs.rq.len() == 2 || cs.slice_timer.is_none() {
                    // Пока текущий был один, таймер мог стоять только на конец бюджета.
                    // Первый сосед добавляет более ранний срок — конец среза.
                    arm_slice(cs, cur, now);
                }
            }
            None => cs.need_resched = true,
        }
    });
}

/// Параметры контекста потока сменились: применить на его домашнем ЦП-ядре.
pub fn update(id: u32) {
    let Some(home) = thread::get(id).and_then(|t| t.home()) else {
        // Не запущен: параметры применятся при постановке в очередь.
        return;
    };
    if Some(home) == percore::current_index() {
        update_local(id);
    } else {
        ipi::post(home, Work::Update, id);
    }
}

/// Применить параметры и у владельца, и у исполняющего его контекст сервера.
pub fn update_local(id: u32) {
    if !homed_here(id) {
        return;
    }
    let now = arch::counter_relaxed();
    with(|cs| {
        account(cs, now);
        update_entity(cs, id);
        // Место одалживают только на одном ЦП-ядре. Ищем сервер при редкой смене
        // параметров во время вызова, чтобы не вести обратную связь на каждом IPC.
        let link = wait::Link::new(id, wait::seq_of(id));
        if wait::is_waiting(link, wait::REPLY)
            && let Some(server) = (0..thread::MAX_THREADS as u32).find(|&peer| {
                thread::get(peer).is_some_and(|s| s.donor.load(Ordering::Acquire) == link.0)
                    && homed_here(peer)
            })
        {
            update_entity(cs, server);
        }
    });
}

fn update_entity(cs: &mut CoreSched, id: u32) {
    let Some(t) = thread::get(id) else {
        return;
    };
    if !matches!(t.state(), State::Runnable | State::Blocked) {
        return;
    }
    // Перенастройка начинает новый период. Повторный Update для тех же параметров
    // не должен снимать ограничение, уже заработанное в новом периоде.
    let resume = sync_params(cs, id) && cancel_replenish(t);
    if runnable(id) {
        if resume {
            cs.rq.enqueue(&mut Ents, id);
        }
        cs.need_resched = true;
    }
}

/// Текущий поток уступает остаток среза.
pub fn yield_now() {
    let now = arch::counter_relaxed();
    with(|cs| {
        account(cs, now);
        if let Some(cur) = cs.current {
            cs.rq.yield_entity(&mut Ents, cur);
        }
        cs.need_resched = true;
    });
}

/// Ловушка FP/SIMD из EL0: отдать регистры текущему потоку. `false` — потока нет.
pub fn fp_trap() -> bool {
    with(|cs| {
        let Some(cur) = cs.current else {
            return false;
        };
        arch::fp_enable();
        cs.fp_on = Some(true);
        if cs.fp_owner != Some(cur) {
            if let Some(owner) = cs.fp_owner {
                // SAFETY: владелец FP — поток этого ЦП-ядра (при его завершении
                // fp_owner сбрасывается), сейчас он не исполняется.
                unsafe { arch::fp_save(thread::fp_mut(owner)) };
            }
            // SAFETY: cur — поток этого ЦП-ядра, он в ядре.
            unsafe { arch::fp_restore(thread::fp_mut(cur)) };
            cs.fp_owner = Some(cur);
            percore::bump(&cs.stats.fp_switches);
        }
        true
    })
}

enum Step {
    Run(u32, *mut TrapFrame),
    /// Поток процесса, который завершается: снять и выбрать снова.
    Reap(u32),
    Idle,
}

/// Кого исполнять. `keep` — текущий остаётся, если нет причины переключаться.
fn choose(keep: bool) -> Option<*mut TrapFrame> {
    loop {
        let more = process::cleanup::service();
        let now = arch::counter_relaxed();
        let step = with(|cs| {
            account(cs, now);
            if keep
                && !cs.need_resched
                && let Some(cur) = cs.current.filter(|&c| runnable(c) && queued(c))
            {
                return if process_alive(cur) {
                    Step::Run(cur, thread::frame_ptr(cur))
                } else {
                    Step::Reap(cur)
                };
            }
            cs.need_resched = false;
            if let Some(h) = cs.hint.take()
                && runnable(h)
                && queued(h)
                && process_alive(h)
            {
                return Step::Run(h, switch_to(cs, h, now, false));
            }
            match cs.rq.pick(&Ents) {
                Some(next) if process_alive(next) => {
                    Step::Run(next, switch_to(cs, next, now, true))
                }
                Some(next) => Step::Reap(next),
                None => {
                    cs.current = None;
                    cs.stats.running.store(0, Ordering::Relaxed);
                    if let Some(t) = cs.slice_timer.take() {
                        timer::cancel(t);
                    }
                    // Простаивающее ЦП-ядро не держит таблиц процесса: их можно разобрать.
                    if cs.ttbr0 != 0 {
                        arch::park_ttbr0();
                        cs.ttbr0 = 0;
                    }
                    Step::Idle
                }
            }
        });
        match step {
            Step::Run(id, frame) => {
                if !crate::vm::work::ready(id) {
                    if more && !process::cleanup::before_return() {
                        continue;
                    }
                    return Some(frame);
                }
                crate::user::resume_region_call(id);
            }
            Step::Reap(id) => kill_local(id),
            Step::Idle if more => continue,
            Step::Idle => return None,
        }
    }
}

/// Кадр, в который вернуться из исключения EL0 (возможно, другого потока). Без готовых
/// потоков — простой.
pub fn next_frame() -> *mut TrapFrame {
    match choose(true) {
        Some(frame) => frame,
        None => idle(),
    }
}

/// Простой ЦП-ядра: WFI при замаскированных IRQ, затем окно с разрешёнными IRQ —
/// обработчики ставят работу в очередь, цикл её забирает.
pub fn idle() -> ! {
    loop {
        arch::irq_disable();
        percore::check_stack_end();
        // Обработчики прерываний в простое (снятие потоков) могли отложить работу.
        crate::user::deferred_work();
        if let Some(frame) = choose(false) {
            // SAFETY: кадр готового потока этого ЦП-ядра; адресное пространство и FP для
            // него настроил switch_to, стек ядра задан при запуске.
            unsafe { arch::resume(frame) }
        }
        // Режим опроса колец (11.4): пока опрос занят, WFI нет, но окно для прерываний
        // открывается на каждом круге — таймеры и просьбы других ЦП-ядер не ждут.
        if percore::current_index().is_some_and(crate::ring::poll) {
            arch::irq_enable();
            arch::irq_disable();
            continue;
        }
        let slept = arch::counter_relaxed();
        arch::wfi();
        if let Some(core) = percore::current() {
            core.wakeups.fetch_add(1, Ordering::Relaxed);
            percore::add(&core.idle_ticks, arch::counter_relaxed().saturating_sub(slept));
        }
        arch::irq_enable();
        arch::irq_disable();
    }
}
