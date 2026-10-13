//! Уведомления (раздел 11.3, веха M2.4): 64-битное слово сигналов. `signal` выполняет
//! OR; ожидание забирает и сбрасывает слово, а если оно пусто — ждёт. Первый ждущий
//! получает всё накопленное.
//!
//! Ждут потоки (`NOTIFY_WAIT`) и заявки колец (11.4): заявка ждёт без потока, её
//! завершение кладёт в кольцо тот, кто выставил биты. Очередь общая, по времени
//! постановки: номер потока — в `Tcb::wait_key`, номер заявки — в её записи.
//! Многократная заявка, забрав слово, встаёт в очередь снова — в конец. Биты, которые
//! забрала заявка, которой уже нет (отменили, кольцо разобрано), не теряются: их получает
//! следующий ждущий.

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
}

/// Кто забрал слово.
enum Woken {
    Thread(u32, u64),
    Ring(Origin, u64),
}

/// `a` встал в очередь раньше `b` (номера идут по кругу).
fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

fn ticket_of(t: u32) -> u32 {
    thread::get(t).map_or(0, |t| t.wait_key.load(Ordering::Relaxed) as u32)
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
        if !ring_first && let Some(t) = self.waiters.take_first(|t| wait::claim(t, wait::NOTIFY)) {
            return Some(Woken::Thread(t, core::mem::take(&mut self.bits)));
        }
        let i = ring?;
        let r = core::mem::replace(&mut self.rings[i], RingWait::EMPTY);
        Some(Woken::Ring(r.origin, core::mem::take(&mut self.bits)))
    }
}

/// Слово `bits` забрала заявка кольца `o`: завершение — в кольцо (без блокировки
/// уведомления). Многократная (её знает кольцо: `Rearm`) встаёт в очередь снова, а если
/// биты уже накопились — забирает их следующим завершением. Ответ — биты, которые заявке
/// не понадобились (её уже нет): их получит следующий ждущий.
fn deliver_ring(id: u32, o: Origin, mut bits: u64) -> Option<u64> {
    loop {
        match ring::deliver(o, 0, 0, [bits, 0]) {
            Outcome::Gone => return Some(bits),
            Outcome::Done => return None,
            Outcome::Rearm => match wait_ring(id, o) {
                Ok(Some(more)) => bits = more,
                Ok(None) => return None,
                Err(e) => {
                    ring::end(o, e);
                    return None;
                }
            },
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
            }),
        }
    }
}

static TABLE: [Notification; MAX_NOTIFICATIONS] =
    [const { Notification::new() }; MAX_NOTIFICATIONS];

fn get(id: u32) -> Option<&'static Notification> {
    TABLE
        .get(id as usize)
        .filter(|n| n.state.load(Ordering::Acquire) == LIVE)
}

pub fn create() -> Option<u32> {
    for (id, n) in TABLE.iter().enumerate() {
        if n.state
            .compare_exchange(FREE, LIVE, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            {
                let mut w = n.w.lock();
                w.bits = 0;
                w.rings = [RingWait::EMPTY; RING_WAITERS];
            }
            n.refs.store(1, Ordering::Release);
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
    loop {
        let waiter =
            n.w.lock()
                .waiters
                .take_first(|t| wait::claim(t, wait::NOTIFY));
        let Some(t) = waiter else {
            break;
        };
        wait::set_result(t, Error::PeerClosed.status(), &[]);
        wait::finish(t);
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
    n.state.store(FREE, Ordering::Release);
}

/// Выставить биты; первый ждущий (если есть) забирает слово целиком.
pub fn signal(id: u32, bits: u64) -> Result<(), Error> {
    let n = get(id).ok_or(Error::PeerClosed)?;
    let mut bits = bits;
    loop {
        let woken = {
            let mut w = n.w.lock();
            w.bits |= bits;
            w.take_waiter()
        };
        match woken {
            None => return Ok(()),
            Some(Woken::Thread(t, value)) => {
                wait::set_result(t, 0, &[value]);
                wait::finish(t);
                return Ok(());
            }
            Some(Woken::Ring(o, value)) => match deliver_ring(id, o, value) {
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
        // SAFETY: me — текущий поток этого ЦП-ядра, он в ядре.
        let f = unsafe { thread::frame_mut(me) };
        f.x[0] = 0;
        f.x[1] = value;
        return Ok(Flow::Written);
    }
    let ticket = w.next_ticket();
    if let Some(t) = thread::get(me) {
        t.wait_key.store(u64::from(ticket), Ordering::Relaxed);
    }
    wait::prepare(me, wait::NOTIFY, id);
    w.waiters.push_back(me);
    drop(w);
    sched::block_current(me);
    Ok(Flow::Blocked)
}

/// Заявка кольца ждёт биты: есть — сразу `Some(слово)`; нет — встаёт в очередь
/// (`None`), и завершение положит в кольцо тот, кто выставит биты.
fn wait_ring(id: u32, origin: Origin) -> Result<Option<u64>, Error> {
    let n = get(id).ok_or(Error::PeerClosed)?;
    let mut w = n.w.lock();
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
    Ok(None)
}

/// Заявка кольца `o` встаёт ждать уведомление `id`; биты, уже ждущие там, — сразу
/// завершением. `Err` — встать не вышло (уведомления нет, мест для заявок нет), завершений
/// не было.
pub fn arm_ring(id: u32, o: Origin) -> Result<(), Error> {
    if let Some(bits) = wait_ring(id, o)?
        && let Some(back) = deliver_ring(id, o, bits)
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

/// Снятие потока: убрать из очереди ждущих.
pub fn remove(id: u32, tid: u32) {
    if let Some(n) = TABLE.get(id as usize) {
        n.w.lock().waiters.remove(tid);
    }
}
