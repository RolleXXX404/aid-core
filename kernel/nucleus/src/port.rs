//! Порты (раздел 11.3, ADR 038): мультиплексор ожидания с пакетами.
//!
//! Источник события (конец канала, таймер, прерывание, домен DMA, поток, процесс) привязан
//! к цели (`Target`): к уведомлению — биты, к порту — наблюдатель с ключом программы
//! (`PORT_BIND`). Наблюдатель — слот в порту, занятый при привязке: событие ничего не
//! выделяет и не отказывает (его шлют и из прерывания). Пока пакет наблюдателя не выдан,
//! новые события сливаются в него — сигналы по OR, счётчик, последнее значение, — поэтому
//! очередь готовых не длиннее числа наблюдателей и не переполняется. Событие после выдачи
//! пакета даёт новый пакет: программа, выбравшая источник досуха после пакета, ничего не
//! теряет.
//!
//! Источник держит ссылку на порт и `Watch` — номер наблюдателя с поколением слота.
//! Поколение растёт с каждым занятием и переживает пересоздание порта в том же слоте, так
//! что событие по устаревшему `Watch` (источник отвязали, пока он сигналил) никуда не
//! попадает. Отвязанный наблюдатель с невыданным пакетом живёт до выдачи: пакет о выходе
//! процесса доходит, хотя процесса уже нет.
//!
//! Ждут потоки (`PORT_WAIT`, со сроком) и заявки колец — в одной очереди, по времени
//! постановки, как у уведомлений; ждущий получает один пакет. Пакет: ключ и слово
//! `[значение : 32 | счётчик : 16 | сигналы : 16]` (`aid_abi::port`).
//!
//! Порядок блокировок: блокировка привязки источника (таймер, таблица прерываний, домен
//! DMA, поток, процесс) → порт; блокировки порта и кольца не вкладываются.
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU32, Ordering};

use aid_abi::Error;
use aid_abi::port::OBSERVERS;
use aid_time::TimerId;

use crate::ipc::Flow;
use crate::lock::SpinLock;
use crate::ring::{self, Origin, Outcome};
use crate::wait::{self, WaitList};
use crate::{notify, sched, thread};

pub const MAX_PORTS: usize = 16;
/// Заявок колец, ждущих один порт.
const RING_WAITERS: usize = 8;

const FREE: u32 = 0;
const LIVE: u32 = 1;

/// Наблюдатель порта: порт, слот и поколение слота при занятии.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Watch {
    port: u32,
    slot: u32,
    generation: u32,
}

/// Куда источник шлёт события: биты уведомления или пакеты наблюдателю порта. Ссылку на
/// цель держит привязка.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Notify { id: u32, bits: u64 },
    Port(Watch),
}

impl Target {
    /// Событие: уведомлению — его биты, наблюдателю — сигналы `signals` и значение `value`
    /// (сливаются с невыданным пакетом).
    pub fn fire(self, signals: u16, value: u64) {
        match self {
            Target::Notify { id, bits } => {
                let _ = notify::signal(id, bits);
            }
            Target::Port(w) => post(w, signals, value),
        }
    }

    /// Отпустить привязку из-под блокировок CSpace и таблицы объектов: наблюдатель — сразу,
    /// ссылка на уведомление или порт — отложенно (`cap::defer_release`, ёмкость — у
    /// контейнера, где лежала привязка).
    pub fn release_later(self) {
        let obj = match self {
            Target::Notify { id, .. } => aid_cap::ObjRef {
                kind: aid_cap::ObjKind::Notification,
                id,
            },
            Target::Port(w) => {
                detach(w);
                aid_cap::ObjRef {
                    kind: aid_cap::ObjKind::Port,
                    id: w.port,
                }
            }
        };
        crate::cap::defer_release(obj);
    }

    /// Привязка снята: отпустить уведомление или наблюдатель (с ссылкой на порт).
    pub fn release(self) {
        match self {
            Target::Notify { id, .. } => notify::release(id),
            Target::Port(w) => {
                detach(w);
                release(w.port);
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Observer {
    /// Слот занят: наблюдатель у источника или его пакет ещё не выдан.
    used: bool,
    /// Источник отпустил наблюдатель: слот освобождается с выдачей пакета.
    detached: bool,
    /// Пакет в очереди готовых.
    queued: bool,
    /// Пакет выдан заявке кольца, исход ещё не известен: слот не освобождать.
    inflight: bool,
    key: u64,
    signals: u16,
    count: u16,
    value: u64,
}

impl Observer {
    const EMPTY: Observer = Observer {
        used: false,
        detached: false,
        queued: false,
        inflight: false,
        key: 0,
        signals: 0,
        count: 0,
        value: 0,
    };
}

/// Пакет, выданный ждущему.
#[derive(Clone, Copy)]
struct Packet {
    slot: usize,
    key: u64,
    signals: u16,
    count: u16,
    value: u64,
}

impl Packet {
    fn info(&self) -> u64 {
        aid_abi::port::info(self.signals, self.count, self.value as u32)
    }
}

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

struct Inner {
    obs: [Observer; OBSERVERS],
    /// Поколение слота: растёт с каждым занятием и при пересоздании порта не сбрасывается.
    generations: [u32; OBSERVERS],
    /// Очередь готовых (номера слотов), по кругу.
    ready: [u8; OBSERVERS],
    head: usize,
    len: usize,
    waiters: WaitList,
    rings: [RingWait; RING_WAITERS],
    ticket: u32,
}

/// Кто взял пакет.
enum Woken {
    Thread(wait::Claimed, Packet),
    Ring(Origin, Packet),
}

/// `a` встал в очередь раньше `b` (номера идут по кругу).
fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

fn ticket_of(t: u32) -> u32 {
    thread::get(t).map_or(0, |t| t.wait_ticket.load(Ordering::Relaxed))
}

impl Inner {
    fn next_ticket(&mut self) -> u32 {
        let t = self.ticket;
        self.ticket = t.wrapping_add(1);
        t
    }

    fn push_ready(&mut self, slot: usize) {
        // Пакет у слота один: очередь не длиннее числа слотов.
        let tail = (self.head + self.len) % OBSERVERS;
        self.ready[tail] = slot as u8;
        self.len += 1;
        self.obs[slot].queued = true;
    }

    /// Вынуть первый готовый пакет. `hold` — выдача ещё может сорваться (заявка кольца):
    /// отвязанный слот не освобождается до исхода.
    fn pop(&mut self, hold: bool) -> Option<Packet> {
        if self.len == 0 {
            return None;
        }
        let slot = usize::from(self.ready[self.head]);
        self.head = (self.head + 1) % OBSERVERS;
        self.len -= 1;
        let o = &mut self.obs[slot];
        let p = Packet {
            slot,
            key: o.key,
            signals: o.signals,
            count: o.count,
            value: o.value,
        };
        o.queued = false;
        o.signals = 0;
        o.count = 0;
        o.inflight = hold;
        if o.detached && !hold {
            *o = Observer::EMPTY;
        }
        Some(p)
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

    /// Есть пакет и ждущий — первый ждущий берёт пакет.
    fn take_waiter(&mut self) -> Option<Woken> {
        if self.len == 0 {
            return None;
        }
        let ring = self.first_ring();
        let ring_first = match (ring, self.waiters.first()) {
            (Some(i), Some(t)) => before(self.rings[i].ticket, ticket_of(t)),
            (Some(_), None) => true,
            (None, _) => false,
        };
        if !ring_first && let Some(c) = self.waiters.take_claim(|t| wait::claim(t, wait::PORT)) {
            let p = self.pop(false)?;
            return Some(Woken::Thread(c, p));
        }
        let i = ring?;
        let r = core::mem::replace(&mut self.rings[i], RingWait::EMPTY);
        let p = self.pop(true)?;
        Some(Woken::Ring(r.origin, p))
    }

    /// Исход выдачи заявке кольца: дошёл — отвязанный слот свободен; заявки уже нет —
    /// пакет обратно (сливается с тем, что пришло за это время).
    fn settle(&mut self, p: &Packet, delivered: bool) {
        let o = &mut self.obs[p.slot];
        o.inflight = false;
        if !delivered {
            o.signals |= p.signals;
            o.count = o.count.saturating_add(p.count);
            if !o.queued {
                o.value = p.value;
                self.push_ready(p.slot);
            }
            return;
        }
        if o.detached && !o.queued {
            *o = Observer::EMPTY;
        }
    }
}

pub struct Port {
    state: AtomicU32,
    refs: AtomicU32,
    inner: SpinLock<Inner>,
}

impl Port {
    const fn new() -> Port {
        Port {
            state: AtomicU32::new(FREE),
            refs: AtomicU32::new(0),
            inner: SpinLock::new(Inner {
                obs: [Observer::EMPTY; OBSERVERS],
                generations: [0; OBSERVERS],
                ready: [0; OBSERVERS],
                head: 0,
                len: 0,
                waiters: WaitList::new(),
                rings: [RingWait::EMPTY; RING_WAITERS],
                ticket: 0,
            }),
        }
    }
}

static TABLE: [Port; MAX_PORTS] = [const { Port::new() }; MAX_PORTS];

fn get(id: u32) -> Option<&'static Port> {
    TABLE
        .get(id as usize)
        .filter(|p| p.state.load(Ordering::Acquire) == LIVE)
}

/// Новый порт с одной ссылкой (на его capability).
pub fn create() -> Option<u32> {
    for (id, p) in TABLE.iter().enumerate() {
        if p.state
            .compare_exchange(FREE, LIVE, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            {
                let mut g = p.inner.lock();
                g.obs = [Observer::EMPTY; OBSERVERS];
                g.head = 0;
                g.len = 0;
                g.rings = [RingWait::EMPTY; RING_WAITERS];
            }
            p.refs.store(1, Ordering::Release);
            return Some(id as u32);
        }
    }
    None
}

pub fn retain(id: u32) {
    if let Some(p) = get(id) {
        p.refs.fetch_add(1, Ordering::Relaxed);
    }
}

/// Последняя ссылка (capability и привязки источников — у каждой своя): ждущим —
/// `PEER_CLOSED`, невыданные пакеты пропадают вместе с портом.
pub fn release(id: u32) {
    let Some(p) = get(id) else {
        return;
    };
    if p.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
        return;
    }
    loop {
        let waiter = p
            .inner
            .lock()
            .waiters
            .take_claim(|t| wait::claim(t, wait::PORT));
        let Some(mut c) = waiter else {
            break;
        };
        c.set_result(Error::PeerClosed.status(), &[]);
        wait::finish(c);
    }
    loop {
        let r = {
            let mut g = p.inner.lock();
            g.rings
                .iter_mut()
                .find(|r| r.used)
                .map(|r| core::mem::replace(r, RingWait::EMPTY))
        };
        let Some(r) = r else {
            break;
        };
        ring::end(r.origin, Error::PeerClosed);
    }
    p.state.store(FREE, Ordering::Release);
}

/// Занять наблюдатель с ключом `key` для источника: ссылку на порт берёт он же (её держит
/// привязка, `Target::release` отпустит). Свободных слотов нет — `NO_RESOURCES`.
pub fn attach(id: u32, key: u64) -> Result<Watch, Error> {
    let p = get(id).ok_or(Error::BadState)?;
    let mut g = p.inner.lock();
    let slot = g
        .obs
        .iter()
        .position(|o| !o.used)
        .ok_or(Error::NoResources)?;
    g.generations[slot] = g.generations[slot].wrapping_add(1);
    g.obs[slot] = Observer {
        used: true,
        key,
        ..Observer::EMPTY
    };
    let w = Watch {
        port: id,
        slot: slot as u32,
        generation: g.generations[slot],
    };
    drop(g);
    p.refs.fetch_add(1, Ordering::Relaxed);
    Ok(w)
}

/// Наблюдатель `w`, если он всё ещё тот самый.
fn slot_of(g: &Inner, w: Watch) -> Option<usize> {
    let s = w.slot as usize;
    (s < OBSERVERS && g.obs[s].used && g.generations[s] == w.generation).then_some(s)
}

/// Источник отпустил наблюдатель: пакета нет — слот свободен, есть — освободится с выдачей.
fn detach(w: Watch) {
    let Some(p) = TABLE.get(w.port as usize) else {
        return;
    };
    let mut g = p.inner.lock();
    if let Some(s) = slot_of(&g, w) {
        let o = &mut g.obs[s];
        o.detached = true;
        if !o.queued && !o.inflight {
            *o = Observer::EMPTY;
        }
    }
}

/// Событие наблюдателю `w`: слить в его пакет и, если кто-то ждёт, выдать.
pub fn post(w: Watch, signals: u16, value: u64) {
    let Some(p) = get(w.port) else {
        return;
    };
    let woken = {
        let mut g = p.inner.lock();
        let Some(s) = slot_of(&g, w) else {
            return;
        };
        let o = &mut g.obs[s];
        o.signals |= signals;
        o.count = o.count.saturating_add(1);
        o.value = value;
        if !o.queued {
            g.push_ready(s);
        }
        g.take_waiter()
    };
    if let Some(woken) = woken {
        hand_out(w.port, woken);
    }
}

/// Пакет программы (`PORT_QUEUE`): отдельный слот, отвязанный сразу, — освободится с
/// выдачей. Свободных слотов нет — `NO_RESOURCES`.
pub fn queue(id: u32, key: u64, value: u64) -> Result<(), Error> {
    let p = get(id).ok_or(Error::BadState)?;
    let woken = {
        let mut g = p.inner.lock();
        let slot = g
            .obs
            .iter()
            .position(|o| !o.used)
            .ok_or(Error::NoResources)?;
        g.generations[slot] = g.generations[slot].wrapping_add(1);
        g.obs[slot] = Observer {
            used: true,
            detached: true,
            key,
            signals: aid_abi::port::USER,
            count: 1,
            value,
            ..Observer::EMPTY
        };
        g.push_ready(slot);
        g.take_waiter()
    };
    if let Some(woken) = woken {
        hand_out(id, woken);
    }
    Ok(())
}

/// Отдать взятый пакет (без блокировки порта) и, пока есть пакеты и ждущие, — следующие.
fn hand_out(id: u32, mut woken: Woken) {
    loop {
        match woken {
            Woken::Thread(mut c, pk) => {
                c.set_result(0, &[pk.key, pk.info()]);
                wait::finish(c);
                return;
            }
            Woken::Ring(o, pk) => {
                let outcome = ring::deliver(o, 0, 0, [pk.key, pk.info()]);
                let Some(p) = TABLE.get(id as usize) else {
                    return;
                };
                let mut g = p.inner.lock();
                g.settle(&pk, outcome != Outcome::Gone);
                // Многократная заявка встаёт в очередь снова — в конец.
                if outcome == Outcome::Rearm
                    && let Err(e) = enqueue_ring(&mut g, o)
                {
                    drop(g);
                    ring::end(o, e);
                    return;
                }
                match g.take_waiter() {
                    Some(next) => woken = next,
                    None => return,
                }
            }
        }
    }
}

fn enqueue_ring(g: &mut Inner, origin: Origin) -> Result<(), Error> {
    let i = g
        .rings
        .iter()
        .position(|r| !r.used)
        .ok_or(Error::NoResources)?;
    let ticket = g.next_ticket();
    g.rings[i] = RingWait {
        used: true,
        ticket,
        origin,
    };
    Ok(())
}

/// Взять пакет или ждать его (`timeout_ns` — срок, 0 — без срока). x1 — ключ, x2 — слово
/// пакета.
pub fn wait(id: u32, me: u32, timeout_ns: u64) -> Result<Flow, Error> {
    let p = get(id).ok_or(Error::PeerClosed)?;
    let mut g = p.inner.lock();
    if let Some(pk) = g.pop(false) {
        drop(g);
        return Ok(Flow::done(0, [pk.key, pk.info()], 2));
    }
    let ticket = g.next_ticket();
    if let Some(t) = thread::get(me) {
        t.wait_ticket.store(ticket, Ordering::Relaxed);
    }
    let seq = wait::prepare(me, wait::PORT, id);
    if timeout_ns > 0 && !wait::arm_timeout(me, seq, timeout_ns, on_timeout) {
        // Срок не взвести — не ждать вовсе: поток ещё ни в какой очереди.
        wait::cancel(me);
        return Err(Error::NoResources);
    }
    g.waiters.push_back(me);
    drop(g);
    sched::block_current(me);
    Ok(Flow::Blocked)
}

fn on_timeout(timer: TimerId, arg: u64) {
    let (tid, seq) = (arg as u32, (arg >> 32) as u32);
    wait::timeout_fired(tid, timer);
    let Some(t) = thread::get(tid) else {
        return;
    };
    let Some(mut c) = wait::claim_link(wait::Link::new(tid, seq), wait::PORT) else {
        return;
    };
    remove(t.blocked_on.load(Ordering::Relaxed), tid);
    c.set_result(Error::TimedOut.status(), &[]);
    wait::finish(c);
}

/// Заявка кольца `o` ждёт пакет порта `id`; пакеты, уже ждущие, — сразу ей (многократной —
/// пока они есть). `Err` — встать не вышло, завершений не было.
pub fn arm_ring(id: u32, o: Origin) -> Result<(), Error> {
    let p = get(id).ok_or(Error::PeerClosed)?;
    let woken = {
        let mut g = p.inner.lock();
        enqueue_ring(&mut g, o)?;
        g.take_waiter()
    };
    if let Some(woken) = woken {
        hand_out(id, woken);
    }
    Ok(())
}

/// Отменённая заявка `o`: снять её с очереди.
pub fn cancel_req(id: u32, o: Origin) {
    if let Some(p) = TABLE.get(id as usize) {
        for r in p.inner.lock().rings.iter_mut() {
            if r.used && r.origin == o {
                *r = RingWait::EMPTY;
            }
        }
    }
}

/// Кольцо `ring` поколения `version` разобрано: снять его заявки.
pub fn cancel_ring(id: u32, ring: u32, version: u32) {
    if let Some(p) = TABLE.get(id as usize) {
        for r in p.inner.lock().rings.iter_mut() {
            if r.used && r.origin.ring == ring && r.origin.version == version {
                *r = RingWait::EMPTY;
            }
        }
    }
}

/// Снятие потока: убрать из очереди ждущих.
pub fn remove(id: u32, tid: u32) {
    if let Some(p) = TABLE.get(id as usize) {
        p.inner.lock().waiters.remove(tid);
    }
}

/// Живых портов (сверка в конце работы init).
pub fn live() -> usize {
    TABLE
        .iter()
        .filter(|p| p.state.load(Ordering::Acquire) == LIVE)
        .count()
}
