// SPDX-License-Identifier: Apache-2.0
//! Уведомления (раздел 11.3, веха M2.4): 64-битное слово сигналов. `signal` выполняет
//! OR; ожидание забирает и сбрасывает слово, а если оно пусто — ждёт. Первый ждущий
//! получает всё накопленное.
//!
//! Ждут потоки (`NOTIFY_WAIT`) и заявки колец (11.4): заявка ждёт без потока, её
//! завершение кладёт в кольцо тот, кто выставил биты. Очередь общая, по времени
//! постановки: номер потока — в `Tcb::wait_ticket`, номер заявки — в её записи.
//! Многократная заявка, забрав слово, встаёт в очередь снова — в конец. Биты, которые
//! забрала заявка, которой уже нет (отменили, кольцо разобрано), не теряются: их получает
//! следующий ждущий.
//!
//! Поколение слота растёт с каждым созданием (ADR 042): источник события шлёт его по копии
//! цели (`Target::Notify` с поколением), и событие, опоздавшее к уже пересозданному в том же
//! слоте уведомлению, никуда не попадает; многократная заявка встаёт в очередь снова только
//! к тому же уведомлению, у которого забрала слово.
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU32, Ordering};

use aid_abi::Error;

use crate::ipc::Flow;
use crate::lock::SpinLock;
use crate::ring::{self, Origin, Outcome};
use crate::wait::{self, WaitList};
use crate::{sched, thread};

pub const MAX_NOTIFICATIONS: usize = 128;
/// Заявок колец, ждущих одно уведомление.
pub const RING_WAITERS: usize = 8;

const FREE: u32 = 0;
const LIVE: u32 = 1;
/// Последняя ссылка ушла, ждущие разбираются (N3): новых заявок нет — `PEER_CLOSED`.
const CLOSING: u32 = 2;
/// Слот занят, поля и поколение ещё не обновлены (N6): события и заявки его не видят.
const INIT: u32 = 3;

#[derive(Clone, Copy)]
struct RingWait {
    used: bool,
    ticket: u32,
    origin: Origin,
}

impl RingWait {
    const EMPTY: RingWait = RingWait {
        used: false,
        ticket: 0,
        origin: Origin::NONE,
    };
}

struct Word {
    bits: u64,
    waiters: WaitList,
    rings: [RingWait; RING_WAITERS],
    /// Номер следующего ждущего.
    ticket: u32,
    /// Поколение слота: растёт с каждым созданием уведомления в нём.
    generation: u32,
}

/// Кто забрал слово (заявка кольца — с поколением уведомления).
enum Woken {
    Thread(wait::Claimed, u64),
    Ring(Origin, u64, u32),
}

/// `a` встал в очередь раньше `b` (номера идут по кругу).
fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

fn ticket_of(t: u32) -> u32 {
    thread::get(t).map_or(0, |t| t.wait_ticket.load(Ordering::Relaxed))
}

impl Word {
    fn next_ticket(&mut self) -> u32 {
        let t = self.ticket;
        self.ticket = t.wrapping_add(1);
        t
    }

    /// Самая ранняя заявка кольца.
    fn first_ring(&self) -> Option<usize> {
        let mut best: Option<usize> = None;
        for (i, r) in self.rings.iter().enumerate() {
            if r.used && best.is_none_or(|b| before(r.ticket, self.rings[b].ticket)) {
                best = Some(i);
            }
        }
        best
    }

    /// Первый ждущий забирает слово целиком.
    fn take_waiter(&mut self) -> Option<Woken> {
        let ring = self.first_ring();
        let ring_first = match (ring, self.waiters.first()) {
            (Some(i), Some(t)) => before(self.rings[i].ticket, ticket_of(t)),
            (Some(_), None) => true,
            (None, _) => false,
        };
        if !ring_first && let Some(c) = self.waiters.take_claim(|t| wait::claim(t, wait::NOTIFY)) {
            return Some(Woken::Thread(c, core::mem::take(&mut self.bits)));
        }
        let i = ring?;
        let r = core::mem::replace(&mut self.rings[i], RingWait::EMPTY);
        Some(Woken::Ring(
            r.origin,
            core::mem::take(&mut self.bits),
            self.generation,
        ))
    }
}

/// Слово `bits` забрала заявка кольца `o`: завершение — в кольцо (без блокировки
/// уведомления). Многократная (её знает кольцо: `Rearm`) встаёт в очередь снова, а если
/// биты уже накопились — забирает их следующим завершением. Ответ — биты, которые заявке
/// не понадобились (её уже нет): их получит следующий ждущий.
fn deliver_ring(id: u32, generation: u32, o: Origin, mut bits: u64) -> Option<u64> {
    loop {
        match ring::deliver(o, 0, 0, [bits, 0]) {
            Outcome::Gone => return Some(bits),
            Outcome::Done => return None,
            Outcome::Rearm => {
                #[cfg(debug_assertions)]
                if o.user_data == aid_abi::ring_fault::BEFORE_REARM && crate::bootargs::ring_race() {
                    let _ = ring::cancel(o.ring, o.user_data);
                }
                match wait_ring(id, Some(generation), o) {
                    Ok(Some(more)) => bits = more,
                    Ok(None) => return None,
                    Err(e) => {
                        ring::end(o, e);
                        return None;
                    }
                }
            }
        }
    }
}

pub struct Notification {
    state: AtomicU32,
    refs: AtomicU32,
    w: SpinLock<Word>,
}

impl Notification {
    const fn new() -> Notification {
        Notification {
            state: AtomicU32::new(FREE),
            refs: AtomicU32::new(0),
            w: SpinLock::new(Word {
                bits: 0,
                waiters: WaitList::new(),
                rings: [RingWait::EMPTY; RING_WAITERS],
                ticket: 0,
                generation: 0,
            }),
        }
    }
}

static TABLE: [Notification; MAX_NOTIFICATIONS] =
    [const { Notification::new() }; MAX_NOTIFICATIONS];

/// Живых уведомлений (снимок, ADR 060).
pub fn live() -> usize {
    TABLE
        .iter()
        .filter(|n| n.state.load(Ordering::Acquire) != FREE)
        .count()
}

fn get(id: u32) -> Option<&'static Notification> {
    TABLE
        .get(id as usize)
        .filter(|n| n.state.load(Ordering::Acquire) == LIVE)
}

pub fn create() -> Option<u32> {
    for (id, n) in TABLE.iter().enumerate() {
        if n.state
            .compare_exchange(FREE, INIT, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            {
                let mut w = n.w.lock();
                w.bits = 0;
                w.rings = [RingWait::EMPTY; RING_WAITERS];
                // Запись потока, забранного при закрытии прежнего уведомления другим (срок,
                // снятие), уберёт забравший; новому уведомлению она не нужна.
                w.waiters = WaitList::new();
                w.generation = w.generation.wrapping_add(1);
            }
            n.refs.store(1, Ordering::Release);
            // Видно — только с новым поколением и чистыми полями (N6).
            n.state.store(LIVE, Ordering::Release);
            return Some(id as u32);
        }
    }
    None
}

pub fn retain(id: u32) {
    if let Some(n) = get(id) {
        n.refs.fetch_add(1, Ordering::Relaxed);
    }
}

/// Последняя ссылка: ждущие потоки и заявки получают `PEER_CLOSED`.
pub fn release(id: u32) {
    let Some(n) = get(id) else {
        return;
    };
    if n.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
        return;
    }
    // Под блокировкой слова: заявка, которую событие вынуло и ставит обратно (`wait_ring`),
    // либо встала до этого и будет разобрана ниже, либо увидит `CLOSING` (N3).
    {
        let _w = n.w.lock();
        n.state.store(CLOSING, Ordering::Release);
    }
    loop {
        let waiter =
            n.w.lock()
                .waiters
                .take_claim(|t| wait::claim(t, wait::NOTIFY));
        let Some(mut c) = waiter else {
            break;
        };
        c.set_result(Error::PeerClosed.status(), &[]);
        wait::finish(c);
    }
    loop {
        let r = {
            let mut w = n.w.lock();
            w.rings
                .iter_mut()
                .find(|r| r.used)
                .map(|r| core::mem::replace(r, RingWait::EMPTY))
        };
        let Some(r) = r else {
            break;
        };
        ring::end(r.origin, Error::PeerClosed);
    }
    // Владелец — до того, как слот снова станет свободным, квота — после (ADR 057).
    let quota = crate::pool::unbind(crate::pool::Kind::Notification, id);
    n.state.store(FREE, Ordering::Release);
    quota.finish();
}

/// Поколение уведомления `id` (для цели события, `Target::Notify`).
pub fn generation(id: u32) -> u32 {
    get(id).map_or(0, |n| n.w.lock().generation)
}

/// Выставить биты; первый ждущий (если есть) забирает слово целиком.
pub fn signal(id: u32, bits: u64) -> Result<(), Error> {
    signal_as(id, None, bits)
}

/// Событие источника по цели с поколением `generation`: уведомление в слоте уже другое —
/// событие никуда не попадает.
pub fn signal_gen(id: u32, generation: u32, bits: u64) {
    let _ = signal_as(id, Some(generation), bits);
}

fn signal_as(id: u32, generation: Option<u32>, bits: u64) -> Result<(), Error> {
    let n = get(id).ok_or(Error::PeerClosed)?;
    let mut bits = bits;
    loop {
        let woken = {
            let mut w = n.w.lock();
            if generation.is_some_and(|g| g != w.generation) {
                return Err(Error::PeerClosed);
            }
            w.bits |= bits;
            w.take_waiter()
        };
        match woken {
            None => return Ok(()),
            Some(Woken::Thread(mut c, value)) => {
                c.set_result(0, &[value]);
                wait::finish(c);
                return Ok(());
            }
            Some(Woken::Ring(o, value, generation)) => match deliver_ring(id, generation, o, value)
            {
                // Заявки уже нет: слово — обратно, следующему ждущему.
                Some(back) => bits = back,
                None => return Ok(()),
            },
        }
    }
}

/// Забрать биты или ждать их.
pub fn wait_bits(id: u32, me: u32) -> Result<Flow, Error> {
    let n = get(id).ok_or(Error::PeerClosed)?;
    let mut w = n.w.lock();
    if w.bits != 0 {
        let value = core::mem::take(&mut w.bits);
        drop(w);
        return Ok(Flow::done(0, [value, 0], 1));
    }
    let ticket = w.next_ticket();
    if let Some(t) = thread::get(me) {
        t.wait_ticket.store(ticket, Ordering::Relaxed);
    }
    wait::prepare(me, wait::NOTIFY, id);
    w.waiters.push_back(me);
    drop(w);
    sched::block_current(me);
    Ok(Flow::Blocked)
}

/// Заявка кольца ждёт биты: есть — сразу `Some(слово)`; нет — встаёт в очередь
/// (`None`), и завершение положит в кольцо тот, кто выставит биты. `generation` — заявка
/// возвращается в очередь после доставки: только к тому же уведомлению.
fn wait_ring(id: u32, generation: Option<u32>, origin: Origin) -> Result<Option<u64>, Error> {
    let n = TABLE.get(id as usize).ok_or(Error::PeerClosed)?;
    let mut w = n.w.lock();
    // Состояние — под блокировкой слова (N3): `release` ставит `CLOSING` под ней же, так что
    // заявка либо встала до этого и будет разобрана, либо видит отказ.
    if n.state.load(Ordering::Acquire) != LIVE || generation.is_some_and(|g| g != w.generation) {
        return Err(Error::PeerClosed);
    }
    if w.bits != 0 {
        return Ok(Some(core::mem::take(&mut w.bits)));
    }
    let i = w
        .rings
        .iter()
        .position(|r| !r.used)
        .ok_or(Error::NoResources)?;
    let ticket = w.next_ticket();
    w.rings[i] = RingWait {
        used: true,
        ticket,
        origin,
    };
    drop(w);
    ring::check_queued(origin, || cancel_req(id, origin));
    Ok(None)
}

/// Заявка кольца `o` встаёт ждать уведомление `id`; биты, уже ждущие там, — сразу
/// завершением. `Err` — встать не вышло (уведомления нет, мест для заявок нет), завершений
/// не было.
pub fn arm_ring(id: u32, o: Origin) -> Result<(), Error> {
    // Уведомление держит вызов (`Held`): поколение — его.
    let generation = generation(id);
    if let Some(bits) = wait_ring(id, Some(generation), o)?
        && let Some(back) = deliver_ring(id, generation, o, bits)
    {
        // Заявку успели отменить — её биты получит следующий ждущий.
        let _ = signal(id, back);
    }
    Ok(())
}

/// Отменённая заявка `o`: снять её с очереди.
pub fn cancel_req(id: u32, o: Origin) {
    if let Some(n) = TABLE.get(id as usize) {
        for r in n.w.lock().rings.iter_mut() {
            if r.used && r.origin == o {
                *r = RingWait::EMPTY;
            }
        }
    }
}

/// Кольцо `ring` поколения `version` разобрано: снять его заявки.
pub fn cancel_ring(id: u32, ring: u32, version: u32) {
    if let Some(n) = TABLE.get(id as usize) {
        for r in n.w.lock().rings.iter_mut() {
            if r.used && r.origin.ring == ring && r.origin.version == version {
                *r = RingWait::EMPTY;
            }
        }
    }
}

/// Самопроверка поколения (ADR 042, часть самопроверки `ports`): уведомление пересоздано в
/// том же слоте — событие по цели с прежним поколением в него не попадает, а многократная
/// заявка с прежним поколением к нему не встаёт. Зовётся до init: таблица пуста.
pub fn selftest() -> Result<(), &'static str> {
    let id = create().ok_or("уведомление не создано")?;
    let old = generation(id);
    release(id);
    let again = create().ok_or("уведомление не пересоздано")?;
    let n = &TABLE[again as usize];
    let r = if again != id {
        Err("пересозданное уведомление — в другом слоте")
    } else {
        signal_gen(id, old, 1);
        let stale = n.w.lock().bits;
        signal_gen(id, generation(id), 2);
        let fresh = n.w.lock().bits;
        let rearm = wait_ring(id, Some(old), Origin::NONE);
        if stale != 0 {
            Err("событие по устаревшей цели попало в пересозданное уведомление")
        } else if fresh != 2 {
            Err("событие по действующей цели не дошло")
        } else if rearm.is_ok() || n.w.lock().rings.iter().any(|r| r.used) {
            Err("заявка с прежним поколением встала к пересозданному уведомлению")
        } else {
            closing_check(n, id)
        }
    };
    release(again);
    r
}

/// N3, N6: заявка, которую событие ставит обратно во время разбора (`CLOSING`), не встаёт —
/// иначе разбор её бы уже не увидел; занимаемый слот (`INIT`) не видит события.
fn closing_check(n: &Notification, id: u32) -> Result<(), &'static str> {
    n.state.store(CLOSING, Ordering::Release);
    let rearm = wait_ring(id, None, Origin::NONE);
    let stuck = n.w.lock().rings.iter().any(|r| r.used);
    n.state.store(INIT, Ordering::Release);
    let signalled = signal(id, 4).is_ok();
    n.state.store(LIVE, Ordering::Release);
    if rearm.is_ok() || stuck {
        Err("заявка встала к уведомлению во время разбора")
    } else if signalled {
        Err("событие попало в занимаемый слот уведомления")
    } else {
        Ok(())
    }
}

/// Снятие потока: убрать из очереди ждущих.
pub fn remove(id: u32, tid: u32) {
    if let Some(n) = TABLE.get(id as usize) {
        n.w.lock().waiters.remove(tid);
    }
}
