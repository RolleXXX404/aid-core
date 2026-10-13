//! Таймеры ядра (раздел 13.2, веха M1.4): очередь дедлайнов с допуском,
//! аппаратный таймер — только на ближайшее нужное событие, периодического тика
//! нет (раздел 9.8). В режимах K и E — физический таймер EL1 (CNTP), в режиме H
//! те же регистры перенаправлены на таймер EL2 (CNTHP). Очередь — своя у каждого
//! ЦП-ядра (в `CoreData`), как и аппаратный таймер: обработчик срабатывает на том
//! ЦП-ядре, где таймер поставлен.

use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

use aid_time::queue::CAPACITY;
use aid_time::{Clock, TimerId, TimerQueue};

use crate::platform::Platform;
use crate::racy::RacyCell;
use crate::{arch, irq, percore};

/// Приоритет таймера ядра: выше обычных устройств.
const PRIORITY: u8 = 0x80;

/// Обработчик срабатывания с аргументом, данным при постановке; зовётся из прерывания
/// таймера на том же ЦП-ядре, очередь при этом свободна.
pub type Callback = fn(TimerId, u64);

/// Сколько записей очереди ЦП-ядра доступно таймеру. Таймеры программ (таймауты
/// ожиданий, объекты-таймеры) не вытесняют таймеры ядра, а срезу планировщика место
/// есть всегда (его таймер на ЦП-ядре один).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    User,
    Kernel,
    Slice,
}

impl Class {
    const fn limit(self) -> usize {
        match self {
            Class::User => CAPACITY / 4 * 3,
            Class::Kernel => CAPACITY - 1,
            Class::Slice => CAPACITY,
        }
    }
}

static CLOCK: RacyCell<Clock> = RacyCell::new(Clock::new(1));
static INTID: AtomicU64 = AtomicU64::new(0);
static IRQS: AtomicU64 = AtomicU64::new(0);
static CALLBACKS: AtomicU64 = AtomicU64::new(0);

pub fn init(p: &Platform, vhe: bool) -> Result<u32, &'static str> {
    let intid = if vhe {
        p.timer_irqs.hyp_phys
    } else {
        p.timer_irqs.phys
    };
    if intid == 0 {
        return Err("в DT нет прерывания таймера");
    }
    // SAFETY: до разрешения прерываний, работает одно ЦП-ядро.
    unsafe { *CLOCK.get() = Clock::new(arch::counter_freq()) };
    disarm();
    irq::register(intid, on_irq, PRIORITY)?;
    INTID.store(u64::from(intid), Ordering::Relaxed);
    Ok(intid)
}

pub fn clock() -> Clock {
    // SAFETY: CLOCK пишется один раз в init, дальше только читается.
    unsafe { *CLOCK.get() }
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
fn with_queue<R>(f: impl FnOnce(&mut TimerQueue<(Callback, u64)>) -> R) -> R {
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

/// Таймер класса `class` через `after_ns`; `None` — квота класса на этом ЦП-ядре исчерпана.
pub fn add_class(
    class: Class,
    after_ns: u64,
    slack_ns: u64,
    period_ns: u64,
    callback: Callback,
    arg: u64,
) -> Option<TimerId> {
    let c = clock();
    let deadline = arch::counter().saturating_add(c.ticks(after_ns));
    add_at(
        class,
        deadline,
        c.ticks(slack_ns),
        c.ticks(period_ns),
        callback,
        arg,
    )
}

/// Таймер на значение счётчика `deadline` (допуск и период — в тиках).
pub fn add_at(
    class: Class,
    deadline: u64,
    slack: u64,
    period: u64,
    callback: Callback,
    arg: u64,
) -> Option<TimerId> {
    with_queue(|q| {
        if q.len() >= class.limit() {
            return None;
        }
        let id = q.insert(deadline, slack, period, (callback, arg)).ok()?;
        reprogram(q);
        Some(id)
    })
}

pub fn cancel(id: TimerId) -> bool {
    with_queue(|q| {
        let found = q.cancel(id);
        reprogram(q);
        found
    })
}

/// Снять таймеры этого ЦП-ядра, подходящие под `f`; сколько снято.
pub fn cancel_where(f: impl FnMut(&(Callback, u64)) -> bool) -> usize {
    with_queue(|q| {
        let n = q.cancel_where(f);
        reprogram(q);
        n
    })
}

/// Сколько таймеров ждёт.
pub fn pending() -> usize {
    with_queue(|q| q.len())
}

fn reprogram(q: &TimerQueue<(Callback, u64)>) {
    match q.next_fire() {
        Some(at) => arm(at),
        None => disarm(),
    }
}

fn on_irq(_intid: u32) {
    IRQS.fetch_add(1, Ordering::Relaxed);
    let now = arch::counter();
    while let Some(t) = with_queue(|q| q.pop_expired(now)) {
        CALLBACKS.fetch_add(1, Ordering::Relaxed);
        let (callback, arg) = t.payload;
        callback(t.id, arg);
    }
    with_queue(|q| reprogram(q));
}

/// Взвести аппаратный таймер на значение счётчика `deadline`.
fn arm(deadline: u64) {
    // SAFETY: регистры таймера текущего EL; в режиме K доступ разрешён EL1PCEN.
    unsafe {
        asm!(
            "msr cntp_cval_el0, {d}",
            "msr cntp_ctl_el0, {on}",
            "isb",
            d = in(reg) deadline,
            on = in(reg) 1u64,
            options(nostack, preserves_flags)
        )
    };
}

/// Выключить аппаратный таймер (линия прерывания снимается).
fn disarm() {
    // SAFETY: как в arm.
    unsafe {
        asm!(
            "msr cntp_ctl_el0, xzr",
            "isb",
            options(nostack, preserves_flags)
        )
    };
}

/// Взведён ли аппаратный таймер.
pub fn armed() -> bool {
    let ctl: u64;
    // SAFETY: чтение CNTP_CTL_EL0.
    unsafe { asm!("mrs {}, cntp_ctl_el0", out(reg) ctl, options(nomem, nostack, preserves_flags)) };
    ctl & 1 != 0
}

pub fn intid() -> u32 {
    INTID.load(Ordering::Relaxed) as u32
}

/// Прерываний таймера с загрузки.
pub fn irqs() -> u64 {
    IRQS.load(Ordering::Relaxed)
}

/// Вызванных обработчиков с загрузки.
pub fn callbacks() -> u64 {
    CALLBACKS.load(Ordering::Relaxed)
}
