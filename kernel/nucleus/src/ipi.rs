// SPDX-License-Identifier: Apache-2.0
//! Сообщения между ЦП-ядрами (раздел 3.5): почтовый ящик на каждое ЦП-ядро и
//! SGI-звонок, объединённый флагом (пока звонок не обработан, новые сообщения не
//! звонят повторно). Разбор — в обработчике звонка.
//!
//! Работа планировщика с потоками («поставить в очередь», «снять», «применить
//! параметры») идёт не через ящик, а через наборы битов по номерам потоков у каждого
//! ЦП-ядра: повторная просьба до разбора сливается с первой, поэтому набор не
//! переполняется и отправителю не нужно ждать — даже если оба ЦП-ядра шлют друг другу
//! с замаскированными IRQ.
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, Ordering};

use aid_sync::Mailbox;

use crate::ktimer::MAX_TIMERS;
use crate::ring::MAX_RINGS;
use crate::smp::MAX_CORES;
use crate::thread::MAX_THREADS;
use crate::{irq, ktimer, percore, ring, sched};

/// SGI звонка в почтовый ящик.
pub const DOORBELL_SGI: u32 = 1;
const PRIORITY: u8 = 0x90;
/// SGI «стоп» (ADR 060): паника и сторожа останавливают остальные ЦП-ядра — сводка снимает
/// неподвижную систему. Приоритет выше всех прерываний ядра.
pub const STOP_SGI: u32 = 2;
const STOP_PRIORITY: u8 = 0x40;
/// «Стоп» разослан: в аварийной сводке ЦП-ядро в сети без отметки `stopped` — не ответило.
static STOP_SENT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Ёмкость не меньше числа ЦП-ядер: широковещательный запрос с ответом от каждого
/// не переполняет ящик отправителя.
static MAILBOXES: [Mailbox<128>; MAX_CORES] = [const { Mailbox::new() }; MAX_CORES];

const WORDS: usize = MAX_THREADS.div_ceil(64);
const TIMER_WORDS: usize = MAX_TIMERS.div_ceil(64);
const RING_WORDS: usize = MAX_RINGS.div_ceil(64);

/// Работа ЦП-ядра: бит — номер потока (или объекта-таймера, или кольца).
struct Pending {
    wake: [AtomicU64; WORDS],
    kill: [AtomicU64; WORDS],
    finish: [AtomicU64; WORDS],
    #[cfg(debug_assertions)]
    return_wait: [AtomicU64; 1],
    update: [AtomicU64; WORDS],
    sweep: [AtomicU64; TIMER_WORDS],
    ring_sweep: [AtomicU64; RING_WORDS],
    poll: [AtomicU64; RING_WORDS],
    stack_mark: [AtomicU64; 1],
    stack_probe: [AtomicU64; 1],
    calibrate: [AtomicU64; 1],
    hold: [AtomicU64; 1],
}

impl Pending {
    const fn new() -> Pending {
        Pending {
            wake: [const { AtomicU64::new(0) }; WORDS],
            kill: [const { AtomicU64::new(0) }; WORDS],
            finish: [const { AtomicU64::new(0) }; WORDS],
            #[cfg(debug_assertions)]
            return_wait: [const { AtomicU64::new(0) }; 1],
            update: [const { AtomicU64::new(0) }; WORDS],
            sweep: [const { AtomicU64::new(0) }; TIMER_WORDS],
            ring_sweep: [const { AtomicU64::new(0) }; RING_WORDS],
            poll: [const { AtomicU64::new(0) }; RING_WORDS],
            stack_mark: [const { AtomicU64::new(0) }; 1],
            stack_probe: [const { AtomicU64::new(0) }; 1],
            calibrate: [const { AtomicU64::new(0) }; 1],
            hold: [const { AtomicU64::new(0) }; 1],
        }
    }
}

static PENDING: [Pending; MAX_CORES] = [const { Pending::new() }; MAX_CORES];

/// Что сделать с потоком на его домашнем ЦП-ядре.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Work {
    /// Поток стал готовым: поставить в очередь.
    Wake,
    /// Снять поток принудительно.
    Kill,
    /// Параметры контекста планирования потока сменились.
    Update,
    /// Объект-таймер перевзведён или уничтожен: убрать его устаревшие записи из очереди
    /// таймеров этого ЦП-ядра (номер — объекта-таймера, не потока).
    Sweep,
    /// Заявки-сроки кольца отменены или кольцо разобрано: убрать их записи из очереди
    /// таймеров этого ЦП-ядра (номер — кольца).
    RingSweep,
    /// Кольцо в режиме опроса разбудили или привязали к этому ЦП-ядру: выйти из простоя и
    /// опросить (номер — кольца; разбор ничего не делает, опрашивает цикл простоя).
    Poll,
    /// Замерить глубину своего стека ядра (`percore::stack_peaks`; номер — 0).
    StackMark,
    /// Самопроверка `stackguard`: переполнить свой стек ядра (номер — 0).
    StackProbe,
    /// Калибровка: замерить себя (`calib::measure_here`, номер — 0).
    Calibrate,
    /// Самопроверка `diagbusy`: взять блокировку кадров и не отпускать (номер — 0).
    Hold,
    /// Последний участник работы с кадром ушёл. Закончить разбор потока.
    Finish,
    /// Стенд: вернуть токен, пока домашний ЦП уже снял поток.
    #[cfg(debug_assertions)]
    ReturnWait,
}
static DROPPED: AtomicU64 = AtomicU64::new(0);
static PONGS: AtomicU64 = AtomicU64::new(0);
static RECEIVED: AtomicU64 = AtomicU64::new(0);
static RINGS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Message {
    Ping { from: u16, seq: u32 },
    Pong { from: u16, seq: u32 },
}

impl Message {
    const fn encode(self) -> u64 {
        let (kind, from, arg) = match self {
            Message::Ping { from, seq } => (1u64, from, seq),
            Message::Pong { from, seq } => (2, from, seq),
        };
        (kind << 56) | ((from as u64) << 32) | arg as u64
    }

    const fn decode(v: u64) -> Option<Message> {
        let (from, arg) = ((v >> 32) as u16, v as u32);
        match v >> 56 {
            1 => Some(Message::Ping { from, seq: arg }),
            2 => Some(Message::Pong { from, seq: arg }),
            _ => None,
        }
    }
}

pub fn init(handlers: &mut irq::Setup) -> Result<(), &'static str> {
    handlers.register(DOORBELL_SGI, on_doorbell, PRIORITY)?;
    handlers.register(STOP_SGI, on_stop, STOP_PRIORITY)
}

/// Положить сообщение в ящик ЦП-ядра `to` и позвонить, если звонок ещё не висит.
pub fn send(to: usize, msg: Message) -> Result<(), &'static str> {
    let mailbox = MAILBOXES.get(to).ok_or("нет такого ЦП-ядра")?;
    mailbox
        .push(msg.encode())
        .map_err(|_| "почтовый ящик переполнен")?;
    if mailbox.ring() {
        RINGS.fetch_add(1, Ordering::Relaxed);
        irq::send_sgi(to, DOORBELL_SGI);
    }
    Ok(())
}

/// Попросить ЦП-ядро `to` сделать `work` с объектом `id` (потоком — на его домашнем
/// ЦП-ядре). Не ждёт и не отказывает: просьба, уже ждущая разбора, сливается с новой.
pub fn post(to: usize, work: Work, id: u32) {
    crate::trace::trace!(ipi::post { to, work, id });
    let (Some(p), Some(mailbox)) = (PENDING.get(to), MAILBOXES.get(to)) else {
        return;
    };
    let set: &[AtomicU64] = match work {
        Work::Wake => &p.wake,
        Work::Kill => &p.kill,
        Work::Finish => &p.finish,
        #[cfg(debug_assertions)]
        Work::ReturnWait => &p.return_wait,
        Work::Update => &p.update,
        Work::Sweep => &p.sweep,
        Work::RingSweep => &p.ring_sweep,
        Work::Poll => &p.poll,
        Work::StackMark => &p.stack_mark,
        Work::StackProbe => &p.stack_probe,
        Work::Calibrate => &p.calibrate,
        Work::Hold => &p.hold,
    };
    let Some(word) = set.get(id as usize / 64) else {
        return;
    };
    let bit = 1u64 << (id % 64);
    // Бит уже стоял — звонил тот, кто его поставил, и разбор его ещё увидит.
    if word.fetch_or(bit, Ordering::AcqRel) & bit == 0 && mailbox.ring() {
        RINGS.fetch_add(1, Ordering::Relaxed);
        irq::send_sgi(to, DOORBELL_SGI);
    }
}

/// Разобрать набор: каждому объекту с поднятым битом — `f`.
fn drain(set: &[AtomicU64], f: fn(u32)) {
    for (w, word) in set.iter().enumerate() {
        let mut bits = word.swap(0, Ordering::AcqRel);
        while bits != 0 {
            let b = bits.trailing_zeros();
            bits &= bits - 1;
            RECEIVED.fetch_add(1, Ordering::Relaxed);
            f(w as u32 * 64 + b);
        }
    }
}

fn on_doorbell(_intid: u32) {
    let Some(me) = percore::current_index() else {
        return;
    };
    if let Some(core) = percore::get(me) {
        percore::bump(&core.ipis);
    }
    let mailbox = &MAILBOXES[me];
    // Флаг звонка — до разбора: просьба, пришедшая во время разбора, позвонит заново.
    mailbox.answer();
    while let Some(v) = mailbox.pop() {
        RECEIVED.fetch_add(1, Ordering::Relaxed);
        match Message::decode(v) {
            Some(Message::Ping { from, seq }) => {
                let pong = Message::Pong {
                    from: me as u16,
                    seq,
                };
                if send(usize::from(from), pong).is_err() {
                    DROPPED.fetch_add(1, Ordering::Relaxed);
                }
            }
            Some(Message::Pong { .. }) => {
                PONGS.fetch_add(1, Ordering::Relaxed);
            }
            None => {}
        }
    }
    let p = &PENDING[me];
    // Сначала снятие: снятый поток будить незачем.
    drain(&p.kill, sched::kill_requested);
    #[cfg(debug_assertions)]
    drain(&p.return_wait, sched::return_wait);
    drain(&p.finish, sched::finish_thread);
    drain(&p.wake, sched::enqueue_local);
    drain(&p.update, sched::update_local);
    drain(&p.sweep, ktimer::sweep);
    drain(&p.ring_sweep, ring::sweep_timers);
    drain(&p.poll, |_| {});
    drain(&p.stack_mark, percore::measure_stack);
    drain(&p.stack_probe, |id| crate::selftest::overflow_own_stack(id));
    drain(&p.calibrate, crate::calib::measure_here);
    drain(&p.hold, crate::selftest::hold_frames);
}

/// «Стоп»: отметиться и стоять с маской IRQ до сброса машины. ЦП-ядро, принявшее прерывание, не
/// держит ни спин-блокировки, ни заёма `CoreLocal` — они маскируют IRQ.
fn on_stop(_intid: u32) {
    if let Some(core) = percore::current() {
        core.stopped.store(1, Ordering::Release);
    }
    crate::arch::halt()
}

/// Разослать «стоп» всем ЦП-ядрам в сети, кроме своего (без ожидания; годится в панике).
pub fn stop_others() {
    let me = percore::current_index();
    STOP_SENT.store(true, Ordering::Release);
    for i in 0..MAX_CORES {
        let online = percore::get(i).is_some_and(|c| c.online.load(Ordering::Acquire) != 0);
        if online && Some(i) != me {
            irq::send_sgi(i, STOP_SGI);
        }
    }
}

/// «Стоп» разослан.
pub fn stop_sent() -> bool {
    STOP_SENT.load(Ordering::Acquire)
}

/// Ждать, пока ЦП-ядра в сети (кроме своего) отметятся остановленными, не дольше `ms`; ответ —
/// сколько не ответило (IRQ замаскированы: висят в ядре).
pub fn wait_stopped(ms: u64) -> usize {
    let me = percore::current_index();
    let deadline = crate::arch::counter()
        .saturating_add(crate::arch::counter_freq().saturating_mul(ms) / 1000);
    loop {
        let late = (0..MAX_CORES)
            .filter(|&i| Some(i) != me)
            .filter_map(percore::get)
            .filter(|c| c.online.load(Ordering::Acquire) != 0 && c.stopped.load(Ordering::Acquire) == 0)
            .count();
        if late == 0 || crate::arch::counter() >= deadline {
            return late;
        }
        core::hint::spin_loop();
    }
}

pub fn pongs() -> u64 {
    PONGS.load(Ordering::Relaxed)
}

/// Принятых сообщений и просьб, отправленных звонков (меньше принятого — звонки
/// объединились) и потерянных ответов (ящик получателя был полон).
pub fn stats() -> (u64, u64, u64) {
    (
        RECEIVED.load(Ordering::Relaxed),
        RINGS.load(Ordering::Relaxed),
        DROPPED.load(Ordering::Relaxed),
    )
}
