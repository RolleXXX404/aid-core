// SPDX-License-Identifier: Apache-2.0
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
//! У наблюдателя не больше одного пакета в выдаче: пока заявке кольца отдаётся его пакет,
//! новые события копятся в наблюдателе, а в очередь готовых он встаёт по исходу выдачи
//! (ADR 041). Исход сверяется с поколением слота: чужого наблюдателя запоздалый исход не
//! тронет.
//!
//! Закрытие (последняя ссылка): порт сначала «закрывается» — новых ожиданий и событий нет,
//! ждущим `PEER_CLOSED`; поток, которого уже забрал другой (срок, снятие), остаётся в
//! очереди, пока забравший его не уберёт (`remove`), — и только опустевшая очередь
//! освобождает слот. Выдача заявке кольца, начатая до закрытия, сверяет эпоху порта: в
//! пересозданный порт она не вернётся.
//!
//! Порядок блокировок: блокировка привязки источника (таймер, таблица прерываний, домен
//! DMA, поток, процесс) → порт; блокировки порта и кольца не вкладываются.
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU16, AtomicU32, Ordering};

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
/// Слот занят, поля и эпоха ещё не обновлены (N6): никто его не видит.
const INIT: u32 = 3;
/// Последняя ссылка ушла, но в очереди ещё поток, забранный другим: слот не свободен.
const CLOSING: u32 = 2;

/// Наблюдатель порта: порт, слот и поколение слота при занятии.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Watch {
    pub port: u32,
    slot: u32,
    generation: u32,
}

/// Куда источник шлёт события: биты уведомления или пакеты наблюдателю порта. Ссылку на
/// цель держит привязка.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// Уведомление `id` с поколением слота при привязке (событие в пересозданное в том же
    /// слоте уведомление не попадёт).
    Notify {
        id: u32,
        bits: u64,
        generation: u32,
    },
    Port(Watch),
}

impl Target {
    /// Событие: уведомлению — его биты, наблюдателю — сигналы `signals` и значение `value`
    /// (сливаются с невыданным пакетом).
    pub fn fire(self, signals: u16, value: u64) {
        match self {
            Target::Notify {
                id,
                bits,
                generation,
            } => notify::signal_gen(id, generation, bits),
            Target::Port(w) => post(w, signals, value),
        }
    }

    /// Последнее событие потока или процесса. Отвязка и постановка
    /// пакета неделимы: на другом ЦП получатель может занять все
    /// места порта сразу после TERMINATED, до возврата из hand_out.
    pub fn terminated(self, code: i64) {
        let signal = aid_abi::port::TERMINATED;
        match self {
            Target::Port(w) => {
                publish(w, signal, code as u64, true);
                release(w.port);
            }
            Target::Notify { .. } => {
                self.fire(signal, code as u64);
                self.release();
            }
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
    /// Поколение слота при выдаче: исход — только тому же наблюдателю.
    generation: u32,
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
    /// Эпоха: растёт с каждым созданием порта в слоте.
    epoch: u32,
}

/// Кто взял пакет (у заявки кольца — с эпохой порта при выдаче).
enum Woken {
    Thread(wait::Claimed, Packet),
    Ring(Origin, Packet, u32),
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
        let generation = self.generations[slot];
        let o = &mut self.obs[slot];
        let p = Packet {
            slot,
            generation,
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
        Some(Woken::Ring(r.origin, p, self.epoch))
    }

    /// Событие наблюдателю `slot`: слить в его пакет. В очередь готовых — если пакет не там
    /// и не в выдаче: у наблюдателя одна выдача, пришедшее за время неё встанет в очередь по
    /// её исходу (`settle`).
    fn merge(&mut self, slot: usize, signals: u16, value: u64) {
        let o = &mut self.obs[slot];
        o.signals |= signals;
        o.count = o.count.saturating_add(1);
        o.value = value;
        if !o.queued && !o.inflight {
            self.push_ready(slot);
        }
    }

    /// Исход выдачи заявке кольца: заявки уже нет — пакет обратно (слит с пришедшим за это
    /// время: значение — последнее). Пришло что-то за время выдачи — в очередь готовых;
    /// иначе отвязанный слот свободен. Наблюдатель — тот же, что при выдаче (поколение), иначе
    /// исход ничего не меняет.
    fn settle(&mut self, p: &Packet, delivered: bool) {
        if !(self.obs[p.slot].used && self.generations[p.slot] == p.generation) {
            return;
        }
        let o = &mut self.obs[p.slot];
        o.inflight = false;
        if !delivered {
            if o.count == 0 {
                o.value = p.value;
            }
            o.signals |= p.signals;
            o.count = o.count.saturating_add(p.count);
        }
        if o.queued {
            return;
        }
        if o.count != 0 {
            self.push_ready(p.slot);
        } else if o.detached {
            *o = Observer::EMPTY;
        }
    }
}

pub struct Port {
    state: AtomicU32,
    refs: AtomicU32,
    /// Квота закрытого порта (`pool::Unbound::into_raw`): возвращается пулу, когда слот
    /// свободен (`free_if_drained`), — закрытие ещё может ждать уборки забранного потока.
    quota: AtomicU16,
    inner: SpinLock<Inner>,
}

impl Port {
    const fn new() -> Port {
        Port {
            state: AtomicU32::new(FREE),
            refs: AtomicU32::new(0),
            quota: AtomicU16::new(0),
            inner: SpinLock::new(Inner {
                obs: [Observer::EMPTY; OBSERVERS],
                generations: [0; OBSERVERS],
                ready: [0; OBSERVERS],
                head: 0,
                len: 0,
                waiters: WaitList::new(),
                rings: [RingWait::EMPTY; RING_WAITERS],
                ticket: 0,
                epoch: 0,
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
            .compare_exchange(FREE, INIT, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            {
                let mut g = p.inner.lock();
                // Свободный слот — с пустой очередью ждущих (её опустошение и освобождает).
                debug_assert!(g.waiters.is_empty());
                g.waiters = WaitList::new();
                g.obs = [Observer::EMPTY; OBSERVERS];
                g.head = 0;
                g.len = 0;
                g.rings = [RingWait::EMPTY; RING_WAITERS];
                g.epoch = g.epoch.wrapping_add(1);
            }
            p.refs.store(1, Ordering::Release);
            // Видно — только с новой эпохой и чистой очередью (N6).
            p.state.store(LIVE, Ordering::Release);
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
/// `PEER_CLOSED`, невыданные пакеты пропадают вместе с портом. Слот свободен, когда пуста
/// очередь ждущих: поток, забранный другим, уберёт забравший (`remove`).
pub fn release(id: u32) {
    let Some(p) = get(id) else {
        return;
    };
    if p.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
        return;
    }
    // Закрывается: `get` больше не находит порт — ни новых ожиданий, ни событий. Владелец
    // снимается сейчас, квота уходит пулу, когда слот свободен (ADR 057).
    p.quota
        .store(crate::pool::unbind(crate::pool::Kind::Port, id).into_raw(), Ordering::Release);
    p.state.store(CLOSING, Ordering::Release);
    crate::vm::pager::port_closed();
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
    let quota = free_if_drained(p, &p.inner.lock());
    finish_quota(quota);
}

/// Закрытый порт с пустой очередью ждущих — свободен (под блокировкой порта: освобождает
/// ровно один — `release` или последний `remove`). Квоту освободивший возвращает пулу уже без
/// блокировки порта (`finish_quota`): разбор пула отвязывает его наблюдателя давления, а тот
/// может быть в этом же порту.
fn free_if_drained(p: &Port, g: &Inner) -> Option<crate::pool::Unbound> {
    let freed = g.waiters.is_empty()
        && p.state
            .compare_exchange(CLOSING, FREE, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok();
    // Квоту забрать до того, как слот займут снова (под блокировкой порта, а `create` её не
    // берёт до CAS) — новое закрытие запишет свою.
    freed.then(|| {
        crate::pool::Unbound::from_raw(
            crate::pool::Kind::Port,
            p.quota.swap(0, Ordering::AcqRel),
        )
    })
}

fn finish_quota(quota: Option<crate::pool::Unbound>) {
    if let Some(q) = quota {
        q.finish();
    }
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

/// Слабая привязка. Чтение состояния и проверка поколения исключают
/// принятие слота порта следующего владельца за прежний.
pub fn observed(w: Watch) -> bool {
    let Some(p) = get(w.port) else { return false };
    let g = p.inner.lock();
    p.state.load(Ordering::Acquire) == LIVE
        && slot_of(&g, w).is_some_and(|s| !g.obs[s].detached)
}

/// Источник отпустил наблюдатель: пакета нет — слот свободен, есть — освободится с выдачей.
/// Устаревший наблюдатель (порт пересоздан в слоте) — ничего.
pub fn detach(w: Watch) {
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
    publish(w, signals, value, false);
}

fn publish(w: Watch, signals: u16, value: u64, last: bool) {
    let Some(p) = get(w.port) else {
        return;
    };
    let woken = {
        let mut g = p.inner.lock();
        let Some(s) = slot_of(&g, w) else {
            return;
        };
        g.obs[s].detached |= last;
        g.merge(s, signals, value);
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
            Woken::Ring(o, pk, epoch) => {
                let outcome = ring::deliver(o, 0, 0, [pk.key, pk.info()]);
                let Some(p) = TABLE.get(id as usize) else {
                    return;
                };
                let mut g = p.inner.lock();
                // Порт закрыли, пока шла выдача: исход некому, многократной заявке — конец.
                if g.epoch != epoch || p.state.load(Ordering::Acquire) != LIVE {
                    drop(g);
                    if outcome == Outcome::Rearm {
                        ring::end(o, Error::PeerClosed);
                    }
                    return;
                }
                g.settle(&pk, outcome != Outcome::Gone);
                // Многократная заявка встаёт в очередь снова — в конец.
                if outcome == Outcome::Rearm
                    && let Err(e) = enqueue_ring(&mut g, o)
                {
                    drop(g);
                    ring::end(o, e);
                    return;
                }
                let next = g.take_waiter();
                drop(g);
                if outcome == Outcome::Rearm {
                    ring::check_queued(o, || cancel_req(id, o));
                }
                match next {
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
    ring::check_queued(o, || cancel_req(id, o));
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

/// Снятие потока (срок, снятие с ЦП-ядра): убрать из очереди ждущих. Закрытый порт, чья
/// очередь так опустела, — свободен.
pub fn remove(id: u32, tid: u32) {
    if let Some(p) = TABLE.get(id as usize) {
        let quota = {
            let mut g = p.inner.lock();
            g.waiters.remove(tid);
            free_if_drained(p, &g)
        };
        finish_quota(quota);
    }
}

/// Занятых портов — живых и закрытых, но ещё не свободных (сверка в конце работы init).
pub fn live() -> usize {
    TABLE
        .iter()
        .filter(|p| p.state.load(Ordering::Acquire) != FREE)
        .count()
}

/// Самопроверка `ports` (ADR 041): закрытие порта, чей поток уже забран другим, и одна
/// выдача на наблюдателя. Зовётся до init: таблица портов пуста.
pub fn selftest() -> Result<(), &'static str> {
    closing_check()?;
    inflight_check()?;
    termination_check()?;
    crate::notify::selftest()
}

/// Второй ЦП мог получить завершение до того, как первый отпустил
/// ссылку на порт. Сохраняем именно такой порядок без задержек.
fn termination_check() -> Result<(), &'static str> {
    let id = create().ok_or("порт завершения не создан")?;
    let Ok(w) = attach(id, 13) else {
        release(id);
        return Err("нет наблюдателя завершения");
    };
    publish(w, aid_abi::port::TERMINATED, 91, true);
    let freed = {
        let mut g = TABLE[id as usize].inner.lock();
        g.pop(false).is_some_and(|p| {
            p.key == 13 && p.signals == aid_abi::port::TERMINATED && p.value == 91
        }) && g.obs.iter().all(|o| !o.used)
    };
    release(id); // ссылка цели
    release(id); // ссылка создавшего
    if !freed {
        return Err("после выдачи TERMINATED остался занятый наблюдатель");
    }
    Ok(())
}

/// Поток в очереди, забранный другим (номер без потока: `wait::claim` его не заберёт, как
/// забранного), — закрытие не освобождает слот, пока его не уберут.
fn closing_check() -> Result<(), &'static str> {
    const STRAY: u32 = u32::MAX - 1;
    let id = create().ok_or("порт не создан")?;
    let p = &TABLE[id as usize];
    p.inner.lock().waiters.push_back(STRAY);
    release(id);
    if p.state.load(Ordering::Acquire) != CLOSING || get(id).is_some() {
        return Err("закрытый порт с забранным потоком в очереди освобождён или виден");
    }
    let other = create().ok_or("второй порт не создан")?;
    release(other);
    if other == id {
        return Err("слот закрытого порта занят новым, пока в очереди забранный поток");
    }
    remove(id, STRAY);
    if p.state.load(Ordering::Acquire) != FREE {
        return Err("слот не освободился, когда забранный поток убран");
    }
    let again = create().ok_or("порт не пересоздан")?;
    let clean = again == id && p.inner.lock().waiters.is_empty();
    release(again);
    if !clean {
        return Err("пересозданный порт — не в том слоте или с чужой очередью");
    }
    Ok(())
}

/// Пакет в выдаче: события копятся, вторая выдача того же наблюдателя невозможна; исход —
/// с поколением: отвязанный слот освобождается по нему, а запоздалый исход не трогает нового
/// наблюдателя в том же слоте.
fn inflight_check() -> Result<(), &'static str> {
    use aid_abi::port::{READABLE, USER};
    let id = create().ok_or("порт не создан")?;
    let r = (|| {
        let w = attach(id, 7)?;
        let s = w.slot as usize;
        let p = &TABLE[id as usize];
        let mut g = p.inner.lock();
        g.merge(s, READABLE, 1);
        let first = g.pop(true).ok_or(Error::Internal)?;
        g.merge(s, USER, 2);
        if g.len != 0 || g.pop(true).is_some() {
            return Err(Error::BadState);
        }
        drop(g);
        // Источник отпустил наблюдатель (как `Target::release`): слот жив, пока пакет в выдаче.
        detach(w);
        release(id);
        let mut g = p.inner.lock();
        if !g.obs[s].used {
            return Err(Error::BadState);
        }
        // Заявки не стало: пакет обратно, слит с пришедшим, значение — последнее.
        g.settle(&first, false);
        let again = g.pop(true).ok_or(Error::Internal)?;
        if again.signals != READABLE | USER || again.count != 2 || again.value != 2 {
            return Err(Error::BadState);
        }
        g.settle(&again, true);
        if g.obs[s].used {
            return Err(Error::BadState);
        }
        drop(g);
        // Новый наблюдатель в том же слоте; запоздалый исход старого его не трогает.
        let w2 = attach(id, 8)?;
        let mut g = p.inner.lock();
        g.settle(&again, false);
        let untouched = w2.slot == w.slot && g.len == 0 && g.obs[s].count == 0;
        drop(g);
        detach(w2);
        release(id);
        if untouched {
            Ok(())
        } else {
            Err(Error::BadState)
        }
    })();
    release(id);
    r.map_err(|e| match e {
        Error::BadState => "пакет наблюдателя выдан дважды или исход тронул чужой слот",
        _ => "наблюдатель не занят или пакет не выдан",
    })
}
