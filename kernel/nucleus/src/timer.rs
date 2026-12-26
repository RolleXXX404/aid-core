// SPDX-License-Identifier: Apache-2.0
//! Таймеры ядра (раздел 13.2, веха M1.4): очередь дедлайнов с допуском,
//! аппаратный таймер — только на ближайшее нужное событие, периодического тика
//! нет (раздел 9.8). В режимах K и E — физический таймер EL1 (CNTP), в режиме H
//! те же регистры перенаправлены на таймер EL2 (CNTHP). Очередь — своя у каждого
//! ЦП-ядра (в `CoreData`), как и аппаратный таймер: обработчик срабатывает на том
//! ЦП-ядре, где таймер поставлен.
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, Ordering};

use aid_time::queue::CAPACITY;
use aid_time::replenish::{Alarm, Alarms};
use aid_time::{Clock, TimerId, TimerQueue};

use crate::process::MAX_PROCESSES;
use crate::thread::MAX_THREADS;

use crate::platform::Platform;
use crate::racy::InitCell;
use crate::{arch, irq, percore};

/// Приоритет таймера ядра: выше обычных устройств.
const PRIORITY: u8 = 0x80;

/// Обработчик срабатывания с аргументом, данным при постановке; зовётся из прерывания
/// таймера на том же ЦП-ядре, очередь при этом свободна.
pub type Callback = fn(TimerId, u64);

/// Сколько записей очереди ЦП-ядра доступно таймеру. Таймеры программ (таймауты
/// ожиданий, объекты-таймеры) не вытесняют таймеры ядра, а срезу планировщика место
/// есть всегда. На ЦП-ядре не больше одного среза и одной заявки
/// передатчика. Две последние записи оставлены этим двум источникам.
/// Сроки пополнения бюджетов имеют отдельные места по номерам TCB.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    User,
    Kernel,
    Slice,
    Console,
}

impl Class {
    const fn limit(self) -> usize {
        match self {
            Class::User => CAPACITY / 4 * 3,
            Class::Kernel => CAPACITY - 2,
            Class::Slice | Class::Console => CAPACITY,
        }
    }
}

/// Гарантированный минимум пользовательских записей очереди ЦП-ядра у каждого процесса
/// (AUD-06): сумма минимумов (32 × 2 = 64) не больше предела класса (96), так что одному
/// процессу достаётся не больше 96 − 31 × 2 = 34 записей на ЦП-ядро, пока соседи не набрали
/// своих минимумов (`aid_time::share::admit`).
const USER_FLOOR: usize = Class::User.limit() / MAX_PROCESSES * 2 / 3;
const _: () = assert!(USER_FLOOR * MAX_PROCESSES <= Class::User.limit() && USER_FLOOR >= 1);

/// Запись очереди: обработчик, его аргумент и владелец (номер процесса + 1; 0 — ядро).
#[derive(Clone, Copy)]
pub struct Entry {
    callback: Callback,
    arg: u64,
    owner: u8,
}

/// Очередь таймеров ЦП-ядра и учёт пользовательских записей по процессам (AUD-06).
pub struct Timers {
    q: TimerQueue<Entry>,
    budgets: Alarms<MAX_THREADS>,
    replenish: fn(Alarm),
    /// Пользовательских записей в очереди у процесса.
    user: [u16; MAX_PROCESSES],
}

impl Timers {
    pub const fn new(replenish: fn(Alarm)) -> Timers {
        Timers {
            q: TimerQueue::new(),
            budgets: Alarms::new(),
            replenish,
            user: [0; MAX_PROCESSES],
        }
    }

    /// Запись ушла из очереди (сработала однократная, снята): снять её с владельца.
    fn forget(&mut self, e: &Entry) {
        if let Some(n) = usize::from(e.owner)
            .checked_sub(1)
            .and_then(|pid| self.user.get_mut(pid))
        {
            debug_assert!(*n > 0, "учёт таймеров процесса ушёл в минус");
            *n = n.saturating_sub(1);
        }
    }
}

static CLOCK: InitCell<Clock> = InitCell::new();
static INTID: AtomicU64 = AtomicU64::new(0);
static IRQS: AtomicU64 = AtomicU64::new(0);
static CALLBACKS: AtomicU64 = AtomicU64::new(0);
static EMPTY_IRQS: AtomicU64 = AtomicU64::new(0);
static EMPTY_FURTHEST: AtomicU64 = AtomicU64::new(0);
static FAR_ARMS: AtomicU64 = AtomicU64::new(0);
static REFUSED: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static BUDGET_PEAK: AtomicU64 = AtomicU64::new(0);

pub fn init(p: &Platform, vhe: bool, handlers: &mut irq::Setup) -> Result<u32, &'static str> {
    let intid = if vhe {
        p.timer_irqs.hyp_phys
    } else {
        p.timer_irqs.phys
    };
    if intid == 0 {
        return Err("в DT нет прерывания таймера");
    }
    // Повторный вызов часы не меняет.
    let _ = CLOCK.set(Clock::new(arch::counter_freq()));
    disarm();
    handlers.register(intid, on_irq, PRIORITY)?;
    INTID.store(u64::from(intid), Ordering::Relaxed);
    Ok(intid)
}

/// Часы счётчика; до `init` — с частотой 1 Гц (сроки огрубляются, но не ломаются).
pub fn clock() -> Clock {
    CLOCK.get().copied().unwrap_or(Clock::new(1))
}

/// Таймер ЦП-ядра выключен до первого `add` (после сброса CNTP_CTL не определён).
pub fn init_cpu() {
    disarm();
}

/// Монотонное время с включения счётчика, нс.
pub fn now_ns() -> u64 {
    clock().ns(arch::counter())
}

/// Очередь текущего ЦП-ядра (IRQ замаскированы на время `f`).
fn with_queue<R>(f: impl FnOnce(&mut Timers) -> R) -> R {
    percore::data().timers.with(f)
}

/// Таймер ядра через `after_ns` с допуском `slack_ns`; `period_ns > 0` — периодический.
pub fn add(after_ns: u64, slack_ns: u64, period_ns: u64, callback: Callback) -> Option<TimerId> {
    add_with(after_ns, slack_ns, period_ns, callback, 0)
}

/// Как `add`, с аргументом для обработчика.
pub fn add_with(
    after_ns: u64,
    slack_ns: u64,
    period_ns: u64,
    callback: Callback,
    arg: u64,
) -> Option<TimerId> {
    add_class(Class::Kernel, after_ns, slack_ns, period_ns, callback, arg)
}

/// Таймер класса `class` (ядра или среза) через `after_ns`; `None` — квота класса на этом
/// ЦП-ядре исчерпана. Таймер с аргументом от программы — `add_user`.
pub fn add_class(
    class: Class,
    after_ns: u64,
    slack_ns: u64,
    period_ns: u64,
    callback: Callback,
    arg: u64,
) -> Option<TimerId> {
    debug_assert!(class != Class::User, "таймер программы — add_user (владелец)");
    add_owned(class, 0, after_ns, slack_ns, period_ns, callback, arg)
}

/// Таймер программы процесса `pid` (таймаут ожидания, объект-таймер, сон и срок заявки
/// кольца) через `after_ns`: в пользовательской квоте ЦП-ядра и в доле процесса (AUD-06).
/// `None` — нет места в квоте или доля процесса исчерпана.
pub fn add_user(
    pid: u32,
    after_ns: u64,
    slack_ns: u64,
    period_ns: u64,
    callback: Callback,
    arg: u64,
) -> Option<TimerId> {
    let owner = u8::try_from(pid.checked_add(1)?).ok()?;
    add_owned(Class::User, owner, after_ns, slack_ns, period_ns, callback, arg)
}

fn add_owned(
    class: Class,
    owner: u8,
    after_ns: u64,
    slack_ns: u64,
    period_ns: u64,
    callback: Callback,
    arg: u64,
) -> Option<TimerId> {
    let c = clock();
    let deadline = arch::counter().saturating_add(c.ticks(after_ns));
    let entry = Entry { callback, arg, owner };
    insert(class, deadline, c.ticks(slack_ns), c.ticks(period_ns), entry)
}

/// Таймер ядра на значение счётчика `deadline` (допуск и период — в тиках).
pub fn add_at(
    class: Class,
    deadline: u64,
    slack: u64,
    period: u64,
    callback: Callback,
    arg: u64,
) -> Option<TimerId> {
    debug_assert!(class != Class::User, "таймер программы — add_user (владелец)");
    insert(class, deadline, slack, period, Entry { callback, arg, owner: 0 })
}

fn insert(class: Class, deadline: u64, slack: u64, period: u64, e: Entry) -> Option<TimerId> {
    let id = with_queue(|t| {
        if t.q.len() >= class.limit() {
            return None;
        }
        let pid = usize::from(e.owner).checked_sub(1);
        if let Some(pid) = pid {
            let used = t.user.iter().map(|&n| usize::from(n)).sum::<usize>();
            debug_assert!(used <= t.q.len());
            if !aid_time::share::admit(&t.user, pid, class.limit(), USER_FLOOR) {
                return None;
            }
        }
        let id = t.q.insert(deadline, slack, period, e).ok()?;
        if let Some(n) = pid.and_then(|pid| t.user.get_mut(pid)) {
            *n += 1;
        }
        reprogram(t);
        Some(id)
    });
    if id.is_none() {
        REFUSED[class as usize].fetch_add(1, Ordering::Relaxed);
    }
    id
}

/// Слот проверен при получении TCB. Отказ по заполнению исключён:
/// срок принадлежит ровно одному потоку, перевзвод заменяет прежний.
pub fn set_budget(slot: u32, incarnation: u32, at: u64) -> TimerId {
    with_queue(|t| {
        let id = t.budgets.arm(slot, incarnation, at).expect("срок вне таблицы потоков");
        let used = t.budgets.len() as u64;
        if used > BUDGET_PEAK.load(Ordering::Relaxed) {
            BUDGET_PEAK.fetch_max(used, Ordering::Relaxed);
        }
        reprogram(t);
        id
    })
}

/// Номера в этой очереди независимы от `q` (таймаут ожидания, срез).
pub fn cancel_budget(slot: u32, id: TimerId) -> bool {
    with_queue(|t| {
        let found = t.budgets.cancel(slot, id);
        if found {
            reprogram(t);
        }
        found
    })
}

pub fn cancel(id: TimerId) -> bool {
    with_queue(|t| {
        let found = t.q.take(id);
        if let Some(timer) = &found {
            t.forget(&timer.payload);
        }
        reprogram(t);
        found.is_some()
    })
}

/// Снять таймеры этого ЦП-ядра, подходящие под `f`; сколько снято.
pub fn cancel_where(mut f: impl FnMut(&(Callback, u64)) -> bool) -> usize {
    with_queue(|t| {
        let Timers { q, user, .. } = t;
        let n = q.cancel_where(|e| {
            let hit = f(&(e.callback, e.arg));
            if hit && let Some(c) = usize::from(e.owner).checked_sub(1).and_then(|p| user.get_mut(p)) {
                *c = c.saturating_sub(1);
            }
            hit
        });
        reprogram(t);
        n
    })
}

/// Сколько таймеров ждёт.
pub fn pending() -> usize {
    with_queue(|t| t.q.len() + t.budgets.len())
}

fn next_deadline(t: &Timers) -> Option<u64> {
    t.q.next_fire().into_iter().chain(t.budgets.next_fire()).min()
}

fn reprogram(t: &Timers) {
    match next_deadline(t) {
        Some(at) => arm(at),
        None => disarm(),
    }
}

fn on_irq(_intid: u32) {
    IRQS.fetch_add(1, Ordering::Relaxed);
    if let Some(core) = percore::current() {
        percore::bump(&core.timer_irqs);
    }
    let now = arch::counter();
    let mut dispatched = false;
    while let Some(fired) = with_queue(|t| {
        let fired = t.q.pop_expired(now)?;
        // Периодический остаётся в очереди (новый срок) — его запись всё ещё за владельцем.
        if fired.period == 0 {
            t.forget(&fired.payload);
        }
        Some(fired)
    }) {
        dispatched = true;
        CALLBACKS.fetch_add(1, Ordering::Relaxed);
        (fired.payload.callback)(fired.id, fired.payload.arg);
    }
    // Обработчик может перевзвести срок или отменить другой. Извлекаем
    // ровно одну запись и освобождаем заём до вызова планировщика.
    while let Some((callback, alarm)) = with_queue(|t| {
        t.budgets.pop_expired(now).map(|a| (t.replenish, a))
    }) {
        dispatched = true;
        CALLBACKS.fetch_add(1, Ordering::Relaxed);
        callback(alarm);
    }
    with_queue(|t| {
        if !dispatched {
            EMPTY_IRQS.fetch_add(1, Ordering::Relaxed);
            let ticks = next_deadline(t).unwrap_or(now).saturating_sub(now);
            if ticks > EMPTY_FURTHEST.load(Ordering::Relaxed) {
                EMPTY_FURTHEST.fetch_max(ticks, Ordering::Relaxed);
            }
        }
        reprogram(t);
    });
}

/// Во время самопроверок BSP работает с замаскированными IRQ. Держим
/// занятыми все оставшиеся места вплоть до резервов среза и консоли.
pub fn check_full(check: impl FnOnce() -> Result<(), &'static str>) -> Result<(), &'static str> {
    let mut ids = [TimerId(0); CAPACITY];
    let start = with_queue(|t| t.q.len());
    let mut used = 0;
    for i in start..CAPACITY {
        let class = match CAPACITY - i {
            1 => Class::Slice,
            2 => Class::Console,
            _ => Class::Kernel,
        };
        let Some(id) = add_class(class, 60_000_000_000, 0, 0, |_, _| {}, 0) else { break };
        ids[used] = id;
        used += 1;
    }
    let result = if used + start == CAPACITY {
        check()
    } else {
        Err("не удалось заполнить очередь перед проверкой пополнения")
    };
    for &id in ids[..used].iter().rev() {
        if !cancel(id) {
            return Err("пополнение затронуло общую очередь таймеров");
        }
    }
    result
}

pub fn print_capacity() {
    let denied = |class: Class| REFUSED[class as usize].load(Ordering::Relaxed);
    crate::kprintln!(
        "@aid:timer-capacity general={CAPACITY} budgets={MAX_THREADS} budget_peak={} user_refused={} kernel_refused={} slice_refused={} console_refused={}",
        BUDGET_PEAK.load(Ordering::Relaxed), denied(Class::User), denied(Class::Kernel),
        denied(Class::Slice), denied(Class::Console)
    );
    crate::kprintln!(
        "@aid:timer-empty irqs={} furthest_ticks={} far_arms={}",
        EMPTY_IRQS.load(Ordering::Relaxed), EMPTY_FURTHEST.load(Ordering::Relaxed),
        FAR_ARMS.load(Ordering::Relaxed)
    );
}

fn arm(deadline: u64) {
    // Урезается только расстояние до следующей аппаратной проверки.
    // При срабатывании pop_expired сверяет исходные абсолютные сроки.
    let compare = clock().compare_at(arch::counter_relaxed(), deadline);
    if compare != deadline {
        FAR_ARMS.fetch_add(1, Ordering::Relaxed);
    }
    arch::timer_arm(compare);
}

fn disarm() {
    arch::timer_disarm();
}

/// Взведён ли аппаратный таймер.
pub fn armed() -> bool {
    arch::timer_armed()
}

pub fn intid() -> u32 {
    INTID.load(Ordering::Relaxed) as u32
}

/// Прерываний таймера с загрузки (всех ЦП-ядер).
pub fn irqs() -> u64 {
    IRQS.load(Ordering::Relaxed)
}

/// Прерываний таймера этого ЦП-ядра с загрузки.
pub fn irqs_here() -> u64 {
    percore::current().map_or(0, |c| c.timer_irqs.load(Ordering::Relaxed))
}

/// Вызванных обработчиков с загрузки.
pub fn callbacks() -> u64 {
    CALLBACKS.load(Ordering::Relaxed)
}
