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

mod budget;
pub mod metrics;
mod retire;

pub use budget::{check_blocked_replenish, on_replenish};
use budget::{account, arm_slice, cancel_replenish, sync_params};
use retire::kill_local;
pub use retire::{exit_current, finish_thread, kill, kill_requested};
#[cfg(debug_assertions)]
pub use retire::return_wait;

use core::sync::atomic::Ordering;

use aid_sched::{Entity, RunQueue, Store, placement};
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
    /// Учтённое к `since` время IRQ, включая текущий обработчик.
    irq_since: u64,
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
            irq_since: 0,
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
    percore::data().sched.with(|cs| tracked(cs, f))
}

fn tracked<R>(cs: &mut CoreSched, f: impl FnOnce(&mut CoreSched) -> R) -> R {
    let depth = cs.rq.len();
    let result = f(cs);
    if cs.rq.len() != depth {
        cs.stats.runtime.queue(cs.rq.len(), arch::counter_relaxed());
    }
    result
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

/// Локальная цепочка A → B → C одалживает одну сущность. `donor` хранит
/// непосредственное ребро (нужно вернуть место B), счёт выставляется A.
/// Разрыв на снятом клиенте завершает обход. Рекурсии на стеке ядра нет.
fn effective_sc(id: u32) -> schedctx::Binding {
    let mut cur = id;
    for _ in 0..thread::MAX_THREADS {
        let Some(t) = thread::get(cur) else {
            return schedctx::Binding::of(schedctx::NONE);
        };
        let donor = wait::Link(t.donor.load(Ordering::Acquire));
        if !wait::is_waiting(donor, wait::REPLY)
            || !thread::get(donor.tid()).is_some_and(|d| d.state() == State::Blocked)
        {
            return schedctx::Binding::of(cur);
        }
        cur = donor.tid();
    }
    // Одалживать может только исполняющийся поток: замкнуть такую
    // цепочку, пока все её клиенты ждут REPLY, невозможно.
    unreachable!("цикл одолженных контекстов планирования")
}

/// Текущий поток этого ЦП-ядра.
pub fn current() -> Option<u32> {
    with(|cs| cs.current)
}

/// Только в диспетчере вызовов до первой смены состояния потока.
/// Поток и его кадр проверены при входе из EL0. Указатель остаётся
/// сырым: вызов может завершить поток. После обработки исключения
/// ни номер, ни указатель больше не используются.
pub struct Entered {
    here: percore::Here,
    tid: u32,
    frame: *mut TrapFrame,
}

impl Entered {
    pub fn here(&self) -> percore::Here {
        self.here
    }

    pub fn tid(&self) -> u32 {
        self.tid
    }

    pub fn frame(&self) -> *mut TrapFrame {
        self.frame
    }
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

/// Войти в поток `next` на этом ЦП-ядре: адресное пространство и FP для EL0 (стек ядра
/// у потока задан при запуске). Системные регистры пишутся, только если меняются, и без
/// ISB: их синхронизирует ERET.
#[inline(always)]
fn enter(cs: &mut CoreSched, next: u32) {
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
}

/// Сделать `next` текущим: параметры контекста, таймер среза, адресное пространство, FP.
/// При передаче места (`handoff`, `rearm` = false) таймер среза остаётся: сущность та же.
fn switch_to(cs: &mut CoreSched, next: u32, now: u64, rearm: bool) {
    // Стек ядра исчерпан — паника здесь, а не тихая порча соседних кадров дальше.
    percore::check_stack_end();
    if cs.current != Some(next) {
        percore::bump(&cs.stats.switches);
        // Причина: 1 — выбор планировщика, 0 — передача места (IPC, `handoff`).
        let prev = cs.current.unwrap_or(aid_trace::IDLE);
        crate::trace::trace!(sched::switch { prev, next, reason: u8::from(rearm) });
    }
    cs.since = now;
    cs.irq_since = cs.stats.runtime.irq_ticks(now);
    sync_params(cs, next);
    if rearm || cs.slice_timer.is_none() {
        arm_slice(cs, next, now);
    }
    enter(cs, next)
}

/// Без текущего потока ни срез, ни корень процесса этому ЦП не нужны.
/// При выходе последнего потока таблицы могут быть освобождены немедленно.
fn leave_current(cs: &mut CoreSched) {
    if let Some(prev) = cs.current.take() {
        cs.stats.runtime.idle();
        crate::trace::trace!(sched::switch { prev, next: aid_trace::IDLE, reason: 4u8 });
        cs.stats.running.store(0, Ordering::Relaxed);
    }
    if let Some(t) = cs.slice_timer.take() {
        timer::cancel(t);
    }
    if cs.ttbr0 != 0 {
        arch::park_ttbr0();
        cs.ttbr0 = 0;
    }
}

/// Быстрый путь IPC (11.1, 6.4) держит планировщик своего ЦП-ядра от начала до
/// переключения: текущий поток известен без поиска, ждущее вытеснение видно сразу (тогда
/// путь не начинается), а готовый получатель встаёт на место текущего без выбора
/// следующего. Под заёмом планировщик не зовётся; блокировки объектов брать можно
/// (порядок «планировщик → объект»).
pub struct Direct {
    cs: percore::LocalMut<'static, CoreSched>,
    me: u32,
    here: percore::Here,
}

/// Заём на том же ЦП, с маской IRQ от входа. До переключения номер
/// потока должен совпадать с проверенным кадром. При ожидающем
/// вытеснении передаём вызов обычному пути.
#[inline(always)]
pub fn begin_direct(entry: &Entered) -> Option<Direct> {
    let Entered { here, tid: me, .. } = *entry;
    let cs = here.data().sched.borrow_masked(here);
    assert!(cs.current == Some(me), "текущий поток изменился при входе");
    if cs.need_resched {
        return None;
    }
    Some(Direct { cs, me, here })
}

impl Direct {
    /// Текущий поток.
    pub fn me(&self) -> u32 {
        self.me
    }

    /// Готовый `to` (вне очереди) встаёт на место текущего и исполняется сразу — без
    /// выбора следующего. Время EL0 уже записано исполнявшемуся потоку;
    /// время одной сущности EEVDF списывается вместе. `donor` — как у `handoff`. Если
    /// так нельзя (текущий не в очереди), передача места идёт обычным порядком, и
    /// следующего выбирает планировщик — с теми же итогами.
    #[inline(always)]
    pub fn switch(
        mut self, to: u32, donor: Option<wait::Link>, at: u64, ipc: crate::trace::Point,
    ) -> Selected {
        let from = self.me;
        if let Some(mut frame) = direct(&mut self.cs, from, to, donor) {
            let next = crate::trace::trace!(@point sched::switch {
                prev: from, next: to, reason: if donor.is_some() { 2u8 } else { 3u8 }
            });
            let here = self.here;
            drop(self);
            frame.selected_at = crate::trace::transfer(here, at, ipc, Some(next));
            return frame;
        }
        crate::trace::transfer(self.here, at, ipc, None);
        // Заём отпускается до `handoff`: тот берёт планировщик снова.
        let here = self.here;
        drop(self);
        handoff(from, to, donor);
        next_frame(here)
    }
}

/// Передать место текущего `from` готовому `to` и войти в `to`, если можно сразу.
#[inline(always)]
fn direct(
    cs: &mut CoreSched,
    from: u32,
    to: u32,
    donor: Option<wait::Link>,
) -> Option<Selected> {
    let (f, t) = (thread::get(from)?, thread::get(to)?);
    if !cs.rq.transfer(&mut Ents, from, to) {
        return None;
    }
    inherit_slot(f, t, to, donor);
    percore::bump(&cs.stats.ipc_fast);
    enter(cs, to);
    Some(Selected::new(t))
}

/// Только после успешного `RunQueue::transfer`. Обе формы передачи
/// места обязаны одновременно сменить параметры и владельца бюджета.
#[inline(always)]
fn inherit_slot(f: &thread::Tcb, t: &thread::Tcb, to: u32, donor: Option<wait::Link>) {
    if t.replenish_timer.load(Ordering::Relaxed) != 0 {
        cancel_replenish(to, t);
    }
    t.applied
        .store(f.applied.load(Ordering::Relaxed), Ordering::Relaxed);
    if let Some(link) = donor {
        t.donor.store(link.0, Ordering::Release);
    } else {
        f.donor.store(wait::Link::NONE.0, Ordering::Release);
        // Сервер вернул место. При следующей постановке применит свои параметры.
        f.applied.store(APPLIED_DEFAULT - 1, Ordering::Relaxed);
    }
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
            if let Some(link) = donor {
                t.donor.store(link.0, Ordering::Release);
            } else {
                f.donor.store(wait::Link::NONE.0, Ordering::Release);
            }
            budget::enqueue(cs, to, now);
            cs.need_resched = true;
            return false;
        }
        inherit_slot(f, t, to, donor);
        cs.hint = Some(to);
        cs.need_resched = true;
        true
    })
}

/// Публикация `online` завершает подготовку стека и CoreData. Политика
/// получает только наблюдаемые значения, без доступа к очередям других ЦП.
fn candidate(i: usize) -> Option<placement::Candidate> {
    let core = percore::get(i)?;
    if core.online.load(Ordering::Acquire) == 0 || percore::data_of(i).is_none() {
        return None;
    }
    Some(placement::Candidate {
        polling: crate::ring::polling(i),
        assigned: core.load.load(Ordering::Relaxed),
    })
}

/// Запустить новый поток; `false` — он уже запущен или его процесс завершается. Звать без
/// блокировок: проигравший запуск снимает учёт и может разобрать процесс.
pub fn start(id: u32) -> bool {
    start_with(id, || {})
}

/// Публикация запуска процесса после последнего возможного отказа,
/// но до Runnable, без заёма планировщика или блокировок процессов.
pub fn start_with(id: u32, publish: impl FnOnce()) -> bool {
    let Some(t) = thread::get(id) else {
        return false;
    };
    let pid = t.process.load(Ordering::Relaxed);
    let Some(home) = placement::home(
        percore::current_index().unwrap_or(0),
        smp::table().count.min(smp::MAX_CORES),
        schedctx::core_of(id),
        candidate,
    ) else {
        return false;
    };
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
    if !thread::mark_started(id, home, kstack as u64, publish) {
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
        if !budget::enqueue(cs, id, now) {
            return;
        }
        match cs.current.filter(|&c| runnable(c) && queued(c)) {
            Some(cur) => {
                if cs.rq.preempts(&Ents, id, cur) {
                    cs.need_resched = true;
                } else if cs.rq.len() == 2 && cs.slice_timer.is_some() {
                    // Дальний срок бюджета нужно сразу заменить сроком
                    // среза. Если таймера нет, первый взвод сделает
                    // choose: будивший ещё может сам встать в ожидание.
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
        update_borrowers(cs, id);
    });
}

/// Редкая смена параметров и отзыв займа. Только конечный сервер
/// исполняет контекст; посредники вернутся с его сущностью при ответе.
/// Снимок обратных рёбер строится за один проход, без записи на пути IPC.
fn update_borrowers(cs: &mut CoreSched, id: u32) {
    let link = wait::Link::new(id, wait::seq_of(id));
    if !wait::is_waiting(link, wait::REPLY) {
        return;
    }
    const _: () = assert!(thread::MAX_THREADS < u16::MAX as usize);
    let mut borrowers = [u16::MAX; thread::MAX_THREADS];
    for peer in 0..thread::MAX_THREADS as u32 {
        let Some(s) = thread::get(peer) else { continue };
        let src = wait::Link(s.donor.load(Ordering::Acquire));
        if !src.is_none() && homed_here(peer) && wait::is_waiting(src, wait::REPLY) {
            borrowers[src.tid() as usize] = peer as u16;
        }
    }
    let mut leaf = id;
    for _ in 0..thread::MAX_THREADS {
        let next = borrowers[leaf as usize];
        if next == u16::MAX {
            break;
        }
        leaf = u32::from(next);
    }
    if leaf != id {
        update_entity(cs, leaf);
    }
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
    let resume = sync_params(cs, id) && cancel_replenish(id, t);
    if runnable(id) {
        if resume {
            budget::enqueue(cs, id, arch::counter_relaxed());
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
    Run(u32),
    /// Поток процесса, который завершается: снять и выбрать снова.
    Reap(u32),
    Idle,
}

/// Выбор окончен. До ERET прерывания не открываются, продолжений
/// больше нет. Учёт и возврат получают один и тот же поток этого ЦП.
#[must_use]
pub struct Selected {
    /// Отметка перед публикацией прямого переключения или 0.
    selected_at: u64,
    tcb: &'static thread::Tcb,
    _local: core::marker::PhantomData<*const ()>,
}

impl Selected {
    fn new(tcb: &'static thread::Tcb) -> Self {
        Self { tcb, selected_at: 0, _local: core::marker::PhantomData }
    }

    #[inline(always)]
    pub fn frame(self, here: percore::Here) -> *mut TrapFrame {
        debug_assert!(arch::irqs_masked());
        debug_assert!(
            here.core().running.load(Ordering::Relaxed).checked_sub(1)
                .and_then(thread::get).is_some_and(|t| core::ptr::eq(t, self.tcb))
        );
        #[cfg(debug_assertions)]
        {
            let cs = here.data().sched.borrow_masked(here);
            debug_assert!(
                cs.rq.len() <= 1 || cs.slice_timer.is_some(),
                "конкурирующие потоки без таймера среза"
            );
        }
        // В отладочной сборке сверка выше тоже оплачивается ядром.
        let at = if cfg!(debug_assertions) { 0 } else { self.selected_at };
        metrics::to_user(here, self.tcb, at);
        self.tcb.frame_ptr()
    }
}

/// При возврате из EL0 текущий остаётся, если нет причины переключаться.
/// Между шагами сохраняется только ссылка на неизменный блок ЦП.
/// Заёмы очереди и планировщика возвращаются до каждого окна IRQ.
fn choose(entry: Option<percore::Here>) -> Option<Selected> {
    let data = entry.map_or_else(percore::data, percore::Here::data);
    loop {
        let more = process::cleanup::service(data, entry);
        let now = arch::counter_relaxed();
        let select = |cs: &mut CoreSched| {
            account(cs, now);
            if entry.is_some()
                && !cs.need_resched
                && let Some(cur) = cs.current.filter(|&c| runnable(c) && queued(c))
            {
                return if process_alive(cur) {
                    // Единственный возврат в прежний поток в обход
                    // switch_to. Время вызова уже списано в account.
                    if cs.slice_timer.is_none() && cs.rq.len() > 1 {
                        arm_slice(cs, cur, now);
                    }
                    Step::Run(cur)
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
                switch_to(cs, h, now, false);
                return Step::Run(h);
            }
            match cs.rq.pick(&Ents) {
                Some(next) if process_alive(next) => {
                    switch_to(cs, next, now, true);
                    Step::Run(next)
                }
                Some(next) => Step::Reap(next),
                None => {
                    leave_current(cs);
                    Step::Idle
                }
            }
        };
        let step = data.sched.with_entry(entry, |cs| tracked(cs, select));
        match step {
            Step::Run(id) => {
                if !crate::vm::work::ready(id) {
                    if more && !process::cleanup::before_return() {
                        continue;
                    }
                    return Some(Selected::new(thread::get(id).expect("нет выбранного потока")));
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
pub fn next_frame(here: percore::Here) -> Selected {
    match choose(Some(here)) {
        Some(frame) => frame,
        None => idle(),
    }
}

/// Простой ЦП-ядра: WFI при замаскированных IRQ, затем окно с разрешёнными IRQ —
/// обработчики ставят работу в очередь, цикл её забирает.
pub fn idle() -> ! {
    if let Some(c) = percore::current() {
        c.runtime.start(arch::counter_relaxed());
    }
    loop {
        arch::irq_disable();
        percore::check_stack_end();
        // Обработчики прерываний в простое (снятие потоков) могли отложить работу.
        crate::user::deferred_work();
        if let Some(selected) = choose(None) {
            let frame = selected.frame(percore::here().expect("нет номера ЦП"));
            // SAFETY: кадр готового потока этого ЦП-ядра; адресное пространство и FP для
            // него настроил switch_to, стек ядра задан при запуске.
            unsafe { arch::resume(frame) }
        }
        // Режим опроса колец (11.4): пока опрос занят, WFI нет, но окно для прерываний
        // открывается на каждом круге — таймеры и просьбы других ЦП-ядер не ждут.
        if !percore::current_index().is_some_and(crate::ring::poll) {
            metrics::sleep();
        }
        metrics::irq_window();
    }
}
