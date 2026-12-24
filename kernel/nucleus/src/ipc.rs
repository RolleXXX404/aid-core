// SPDX-License-Identifier: Apache-2.0
//! Синхронный IPC (раздел 11.1, веха M2.4): точки входа, вызов с ответом.
//!
//! Сообщение — метка, до 7 слов в x1–x7 и бэдж capability отправителя (его видит
//! получатель в x9). `call` даёт серверу одноразовое право ответа (`Tcb::reply_to`).
//!
//! Быстрый путь (6.4): получатель ждёт на этом же ЦП-ядре — сообщение кладётся прямо в
//! его регистры, и он исполняется сразу, вместо клиента и на его контексте планирования
//! (`sched::handoff`); ответ возвращает место клиенту так же. Получатель с другого
//! ЦП-ядра будится сообщением (медленный путь). Получателей нет — отправитель ждёт в
//! очереди точки входа.
//!
//! Кольца (11.4, ADR 031): отправителем и получателем бывает и заявка кольца — без потока.
//! Отправитель-заявка ждёт в той же очереди, что потоки, по порядку постановки
//! (`Tcb::wait_ticket`), с копией сообщения в запасе ядра (`SENDS`). Получатель-заявка
//! берёт сообщение в буфер группы своего кольца; право ответа на `call` тогда — у кольца
//! (`ring::grant_reply`), а ответ клиенту-заявке ложится в буфер, взятый при подаче.
//! Получатели-потоки идут раньше заявок; заявки сервер не одалживает себе контекст клиента.
//!
//! Capabilities в сообщении (ADR 036): номера — в словах сразу за данными (`MsgInfo::caps`),
//! перенос — с изъятием. Посылка их только проверяет (`check`); забирает их у отправителя
//! доставка: скрывает у него и кладёт копии получателю (`give`), затем, смотря по исходу,
//! скрытое уходит (`commit`) или копии убираются и отправителю всё снова видно (`abort`). До
//! доставки capabilities — у отправителя, поэтому брошенная посылка (точку входа закрыли,
//! поток сняли, заявку отменили) ничего не возвращает. Две CSpace разом не блокируются, и
//! CSpace не берётся под блокировкой точки входа: порядок «CSpace → объекты → точка входа»
//! занят освобождением capability.
//!
//! Порядок блокировок: точка входа — внутренняя (под ней не зовётся планировщик), под ней —
//! только запас `SENDS`; блокировки точки входа и кольца не вкладываются.
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU32, Ordering};

use aid_abi::Error;
use aid_abi::ipc::MsgInfo;
use aid_cap::{Cap, Handle, ObjKind, Objects, Rights};

use crate::arch::TrapFrame;
use crate::cap;
use crate::lock::SpinLock;
use crate::process::Ident;
use crate::ring::{self, NoBuffer, Origin, Outcome};
use crate::wait::{self, Link, WaitList};
use crate::{percore, process, sched, thread};

mod payload;
pub use payload::RingMsg;
pub use payload::{leased, pages, reap_payloads, release_thread};
use payload::Source;

pub const MAX_ENDPOINTS: usize = 128;
/// Отправителей-заявок колец, ждущих получателя, — на все точки входа: копии их сообщений
/// лежат в запасе ядра (`SENDS`).
pub const RING_SENDS: usize = 64;
/// Получателей-заявок колец на одной точке входа.
const RING_RECEIVERS: usize = 4;

const FREE: u32 = 0;
const LIVE: u32 = 1;

struct Queues {
    /// Отправители-потоки, ждущие получателя (FIFO): `send` и `call`.
    senders: WaitList,
    /// Получатели, ждущие сообщения (LIFO: последний пришедший — с самым тёплым кэшем).
    receivers: WaitList,
    /// Отправителей-заявок колец в очереди (сами — в `SENDS`).
    ring_sends: u32,
    /// Получатели-заявки колец.
    ring_recvs: [RingRecv; RING_RECEIVERS],
    /// Номер следующего отправителя: потоки и заявки — в одной очереди по порядку.
    ticket: u32,
}

impl Queues {
    fn next_ticket(&mut self) -> u32 {
        let t = self.ticket;
        self.ticket = t.wrapping_add(1);
        t
    }
}

pub struct Endpoint {
    state: AtomicU32,
    refs: AtomicU32,
    q: SpinLock<Queues>,
}

impl Endpoint {
    const fn new() -> Endpoint {
        Endpoint {
            state: AtomicU32::new(FREE),
            refs: AtomicU32::new(0),
            q: SpinLock::ranked(crate::lock::rank::CHANNEL, Queues {
                senders: WaitList::new(),
                receivers: WaitList::new(),
                ring_sends: 0,
                ring_recvs: [RingRecv::FREE; RING_RECEIVERS],
                ticket: 0,
            }),
        }
    }
}

/// Отправитель — заявка кольца: копия сообщения (при подаче), бэдж capability, ждёт ли
/// ответа и номер в общей очереди отправителей точки входа `ep`.
struct RingSend {
    used: bool,
    ep: u32,
    ticket: u32,
    origin: Origin,
    /// Процесс, подавший заявку: capabilities сообщения доставка возьмёт из его CSpace.
    owner: Ident,
    badge: u64,
    call: bool,
    msg: RingMsg,
}

impl RingSend {
    const FREE: RingSend = RingSend {
        used: false,
        ep: 0,
        ticket: 0,
        origin: Origin::NONE,
        owner: Ident::NONE,
        badge: 0,
        call: false,
        msg: RingMsg::EMPTY,
    };
}

/// Запас отправителей-заявок всех точек входа.
static SENDS: SpinLock<[RingSend; RING_SENDS]> =
    SpinLock::ranked(crate::lock::rank::SENDS, [const { RingSend::FREE }; RING_SENDS]);

/// Получатель — заявка кольца: сообщения кладёт в буферы группы своего кольца.
#[derive(Clone, Copy)]
struct RingRecv {
    used: bool,
    origin: Origin,
}

impl RingRecv {
    const FREE: RingRecv = RingRecv {
        used: false,
        origin: Origin::NONE,
    };
}

/// Кто ждёт ответа: поток (его ожидание — `wait::Link`) или заявка кольца (`IPC_CALL`).
/// Слово `Tcb::reply_to`: у потока — `Link` (номер потока меньше 2³¹), у заявки — бит 31,
/// поколение кольца (32 бита), номер кольца (5 бит) и номер заявки (26 бит,
/// `ring::REQ_MASK`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Client {
    Thread(Link),
    Ring(Origin),
}

impl Client {
    const RING: u64 = 1 << 31;

    pub fn encode(self) -> u64 {
        match self {
            Client::Thread(link) => link.0,
            Client::Ring(o) => {
                (u64::from(o.version) << 32)
                    | Self::RING
                    | (u64::from(o.ring) << 26)
                    | u64::from(o.req & ring::REQ_MASK)
            }
        }
    }

    /// `None` — права ответа нет (`Link::NONE`).
    pub fn decode(v: u64) -> Option<Client> {
        if v == Link::NONE.0 {
            return None;
        }
        if v & Self::RING == 0 {
            return Some(Client::Thread(Link(v)));
        }
        Some(Client::Ring(Origin {
            ring: ((v >> 26) & 0x1f) as u32,
            version: (v >> 32) as u32,
            req: v as u32 & ring::REQ_MASK,
            user_data: 0,
        }))
    }
}

static EPS: [Endpoint; MAX_ENDPOINTS] = [const { Endpoint::new() }; MAX_ENDPOINTS];

/// Живых точек входа (снимок, ADR 060).
pub fn live() -> usize {
    EPS.iter()
        .filter(|e| e.state.load(Ordering::Acquire) != FREE)
        .count()
}

#[inline]
fn ep(id: u32) -> Option<&'static Endpoint> {
    EPS.get(id as usize)
        .filter(|e| e.state.load(Ordering::Acquire) == LIVE)
}

/// Новая точка входа с одной ссылкой (на её capability).
pub fn create() -> Option<u32> {
    for (id, e) in EPS.iter().enumerate() {
        if e.state
            .compare_exchange(FREE, LIVE, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            {
                let mut q = e.q.lock();
                q.ring_sends = 0;
                q.ring_recvs = [RingRecv::FREE; RING_RECEIVERS];
                // Записи потоков, забранных при закрытии прежней точки входа другим (снятие),
                // уберут забравшие (`cancel_wait`); новой точке входа они не нужны.
                q.senders = WaitList::new();
                q.receivers = WaitList::new();
            }
            e.refs.store(1, Ordering::Release);
            return Some(id as u32);
        }
    }
    None
}

pub fn retain(id: u32) {
    if let Some(e) = ep(id) {
        e.refs.fetch_add(1, Ordering::Relaxed);
    }
}

/// Последняя ссылка: все ждущие — потоки и заявки колец — получают `PEER_CLOSED`, слот
/// освобождается.
pub fn release(id: u32) {
    let Some(e) = ep(id) else {
        return;
    };
    if e.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
        return;
    }
    // Заявки колец — по одной: завершение кладётся без блокировки точки входа.
    loop {
        let origin = {
            let mut q = e.q.lock();
            take_ring_recv(&mut q)
                .map(|r| r.origin)
                .or_else(|| take_ring_send(&mut q, id).map(|s| s.origin))
        };
        let Some(o) = origin else {
            break;
        };
        ring::end(o, Error::PeerClosed);
    }
    loop {
        let waiter = {
            let mut q = e.q.lock();
            q.senders
                .take_claim(|t| wait::claim(t, wait::SEND).or_else(|| wait::claim(t, wait::CALL)))
                .or_else(|| q.receivers.take_claim(|t| wait::claim(t, wait::RECV)))
        };
        let Some(mut w) = waiter else {
            break;
        };
        if in_exception(w.tid()) {
            crate::excmsg::abandoned(w);
            continue;
        }
        if w.frame().x[8] & aid_abi::ipc::EXTENDED != 0 {
            release_thread(w.tid());
        }
        w.set_result(Error::PeerClosed.status(), &[]);
        wait::finish(w);
    }
    // Владелец — до того, как слот снова станет свободным, квота — после (ADR 057).
    let quota = crate::pool::unbind(crate::pool::Kind::Endpoint, id);
    e.state.store(FREE, Ordering::Release);
    quota.finish();
}

/// Поток приостановлен исключением (его сообщение — в TCB, а не в регистрах).
fn in_exception(id: u32) -> bool {
    thread::get(id).is_some_and(|t| t.in_exception.load(Ordering::Acquire))
}

/// Сообщение в регистрах: метка и слова данных.
#[derive(Clone, Copy, Debug)]
pub struct Msg {
    pub info: MsgInfo,
    pub words: [u64; 7],
    pub extra: u16,
}

impl Msg {
    const EMPTY: Msg = Msg {
        info: MsgInfo::new(0, 0),
        words: [0; 7],
        extra: 0,
    };

    /// Из регистров потока (x1–x7, метка — старшие биты x8).
    fn from_frame(f: &TrapFrame) -> Msg {
        let (info, extra) = MsgInfo::decode_extended(f.x[8]).unwrap_or_default();
        Msg {
            info,
            words: message_words(f),
            extra,
        }
    }

    pub fn snapshot(&self, tid: u32) -> Result<(), Error> {
        if self.extra != 0 {
            payload::save_thread(tid, self.extra)?;
        }
        Ok(())
    }
}

/// Слова сообщения из регистров x1–x7 — по регистру: memcpy на таких малых копиях
/// дороже самой копии.
#[inline(always)]
fn message_words(f: &TrapFrame) -> [u64; 7] {
    [f.x[1], f.x[2], f.x[3], f.x[4], f.x[5], f.x[6], f.x[7]]
}

impl Msg {
    /// Слова с номерами capabilities — сразу за данными.
    fn cap_words(&self) -> core::ops::Range<usize> {
        let w = usize::from(self.info.words).min(self.words.len());
        w..(w + usize::from(self.info.caps)).min(self.words.len())
    }

    /// Сообщение без capabilities: их слова — нули.
    fn strip(&mut self) {
        let r = self.cap_words();
        self.words[r].fill(0);
        self.info.caps = 0;
    }
}

fn process_of(tid: u32) -> u32 {
    thread::get(tid).map_or(u32::MAX, |t| t.process.load(Ordering::Relaxed))
}

fn cspace(pid: u32) -> Option<&'static SpinLock<cap::KCSpace>> {
    process::get(pid).map(|p| &p.cspace)
}

/// Номер capability из слова сообщения (дескриптор — 32 бита).
fn handle_of(w: u64) -> Handle {
    Handle::from_raw(w).unwrap_or(Handle::INVALID)
}

/// Процесс потока `tid` (поток жив — номер его процесса не ушёл другому).
fn thread_ident(tid: u32) -> Ident {
    Ident::of(process_of(tid))
}

/// CSpace процесса `who` под блокировкой — если номер всё ещё его.
fn with_cspace<R>(who: Ident, f: impl FnOnce(&mut cap::KCSpace) -> R) -> Option<R> {
    let mut cs = cspace(who.pid)?.lock();
    who.current().then(|| f(&mut cs))
}

/// Проверить capabilities сообщения процесса `pid` при посылке: их не больше `CAPS_MAX`,
/// вместе со словами данных — не больше семи, каждая есть и с правом `TRANSFER`, повторов
/// нет. Забирает их только доставка (`give`): до неё capabilities у отправителя.
pub fn check(pid: u32, msg: &Msg) -> Result<(), Error> {
    let caps = usize::from(msg.info.caps);
    if caps == 0 {
        return Ok(());
    }
    if caps > usize::from(aid_abi::ipc::CAPS_MAX)
        || usize::from(msg.info.words) + caps > msg.words.len()
    {
        return Err(Error::InvalidArgs);
    }
    let words = &msg.words[msg.cap_words()];
    let mut cs = cspace(pid).ok_or(Error::Internal)?.lock();
    // Без копии capability и без `OBJECTS` у capability без цепочки отзыва (AID Labs, H19).
    let mut objs = cap::LazyObjects::new();
    for (i, &w) in words.iter().enumerate() {
        let h = Handle::from_raw(w).ok_or(Error::InvalidHandle)?;
        cs.check(h, Rights::TRANSFER, &mut objs).map_err(cap::to_abi)?;
        if words[..i].contains(&w) {
            return Err(Error::InvalidArgs);
        }
    }
    Ok(())
}

/// Перенести capabilities сообщения от отправителя `from` процессу-получателю `to`: у
/// отправителя они скрываются (слоты держатся, дескрипторы их не находят), копии ложатся в
/// CSpace получателя, их номера — в те же слова `msg`. Исход доставки решают `commit` и
/// `abort`. Взять не вышло (закрыты после посылки, процесса уже нет) или все не помещаются у
/// получателя — сообщение уходит без capabilities, и они остаются у отправителя.
///
/// Копии берут ссылки на объекты под блокировкой отправителя — объекты не уйдут, даже если он
/// тем временем умрёт, — а вставка идёт под блокировкой получателя: двух CSpace сразу нет.
fn give(from: Ident, to: Ident, msg: &mut Msg) {
    if msg.info.caps == 0 {
        return;
    }
    let range = msg.cap_words();
    let n = range.len();
    // Только номера capabilities отправителя, а не всё сообщение: при отказе `strip` обнулит их
    // слова (и номера, которые успела записать вставка), прочие слова вставка не трогает. Копии
    // capabilities — `Option`: пустой массив — без заполнения 4 × `Cap` (AID Labs, H19).
    let mut handles = [0u64; CAPS];
    let mut caps: [Option<Cap>; CAPS] = [None; CAPS];
    let took = n <= CAPS && {
        for (h, &w) in handles.iter_mut().zip(&msg.words[range.clone()]) {
            *h = w;
        }
        hide_caps(from, &handles[..n], &mut caps[..n])
    };
    if took && insert_caps(to, &caps[..n], &mut msg.words[range]) {
        return;
    }
    if took {
        let mut objs = cap::LazyObjects::new();
        for c in caps[..n].iter().flatten() {
            objs.release(c.obj);
        }
        drop(objs);
        unhide_handles(from, &handles[..n]);
    }
    msg.strip();
}

/// Capabilities в сообщении не больше.
const CAPS: usize = aid_abi::ipc::CAPS_MAX as usize;

/// Скрыть capabilities `words` у отправителя — все или ни одной — и взять на их объекты по
/// ссылке для копий.
fn hide_caps(from: Ident, words: &[u64], caps: &mut [Option<Cap>]) -> bool {
    with_cspace(from, |cs| {
        let mut objs = cap::LazyObjects::new();
        for (k, &w) in words.iter().enumerate() {
            // Повтор не найдётся: первый такой же номер уже скрыт.
            match cs.hide(handle_of(w), Rights::TRANSFER, &mut objs) {
                Ok(c) => caps[k] = Some(c),
                Err(_) => {
                    for &u in &words[..k] {
                        cs.unhide(handle_of(u));
                    }
                    return false;
                }
            }
        }
        for c in caps.iter().flatten() {
            objs.retain(c.obj);
        }
        true
    })
    .unwrap_or(false)
}

/// Положить копии `caps` в CSpace процесса `to` — все или ни одной; их номера — в `words`.
fn insert_caps(to: Ident, caps: &[Option<Cap>], words: &mut [u64]) -> bool {
    let Some(p) = process::get(to.pid) else {
        return false;
    };
    let mut cs = p.cspace.lock();
    // Под блокировкой CSpace: ни разбираемому процессу, ни занявшему его номер.
    if !p.accepts_caps() || !to.current() || cs.capacity() - cs.count() < caps.len() {
        return false;
    }
    for (k, c) in caps.iter().enumerate() {
        match c.map(|c| cs.insert(c)) {
            Some(Ok(h)) => words[k] = h.raw(),
            // Место проверено выше; на всякий случай — откат вставленного.
            _ => {
                for &w in &words[..k] {
                    let _ = cs.remove(handle_of(w));
                }
                return false;
            }
        }
    }
    true
}

/// Отправителю снова видны capabilities сообщения `orig` (скрытые `give`).
fn unhide(from: Ident, orig: &Msg) {
    unhide_handles(from, &orig.words[orig.cap_words()]);
}

/// Отправителю снова видны capabilities с номерами `handles` (скрытые `give`).
fn unhide_handles(from: Ident, handles: &[u64]) {
    with_cspace(from, |cs| {
        for &w in handles {
            cs.unhide(handle_of(w));
        }
    });
}

/// Доставка состоялась: у отправителя скрытые capabilities уходят насовсем (ссылки на
/// объекты — у копий получателя). `orig` — сообщение отправителя, `out` — доставленное.
fn commit(from: Ident, orig: &Msg, out: &Msg) {
    if out.info.caps == 0 {
        return;
    }
    with_cspace(from, |cs| {
        let mut objs = cap::LazyObjects::new();
        for &w in &orig.words[orig.cap_words()] {
            cs.drop_hidden(handle_of(w), &mut objs);
        }
    });
}

/// Доставка сорвалась после `give`: копии у получателя `to` (номера — в `out`) убираются,
/// отправителю capabilities снова видны — сообщение остаётся за ним (вернётся в очередь или
/// уйдёт другому получателю).
fn abort(from: Ident, to: Ident, orig: &Msg, out: &Msg) {
    if out.info.caps == 0 {
        return;
    }
    with_cspace(to, |cs| {
        let mut objs = cap::LazyObjects::new();
        for &w in &out.words[out.cap_words()] {
            if let Ok(c) = cs.remove(handle_of(w)) {
                objs.release(c.obj);
            }
        }
    });
    unhide(from, orig);
}

/// Положить сообщение в регистры получателя: x0 = 0, x1–x7, метка в x8, бэдж в x9.
#[inline(always)]
fn deliver(f: &mut TrapFrame, msg: &Msg, badge: u64) {
    f.x[0] = 0;
    // Все семь слов, затем нули сверх данных и номеров capabilities — прямыми записями
    // (переход по таблице): memset/memcpy на таких малых копиях дороже самих копий.
    [f.x[1], f.x[2], f.x[3], f.x[4], f.x[5], f.x[6], f.x[7]] = msg.words;
    match msg.info.words + msg.info.caps {
        0 => [f.x[1], f.x[2], f.x[3], f.x[4], f.x[5], f.x[6], f.x[7]] = [0; 7],
        1 => [f.x[2], f.x[3], f.x[4], f.x[5], f.x[6], f.x[7]] = [0; 6],
        2 => [f.x[3], f.x[4], f.x[5], f.x[6], f.x[7]] = [0; 5],
        3 => [f.x[4], f.x[5], f.x[6], f.x[7]] = [0; 4],
        4 => [f.x[5], f.x[6], f.x[7]] = [0; 3],
        5 => [f.x[6], f.x[7]] = [0; 2],
        6 => f.x[7] = 0,
        _ => {}
    }
    f.x[8] = info_word(msg);
    f.x[9] = badge;
}

/// Чем закончился вызов для текущего потока. Кадр текущего потока пишет только диспетчер
/// вызова (`user::syscall`): пока поток не встал в ожидание, кадр его.
pub enum Flow {
    /// Готово: статус (x0) и первые `n` значений (x1…).
    Done {
        status: i64,
        values: [u64; 2],
        n: usize,
    },
    /// Сообщение текущему потоку (`recv`) с бэджем отправителя.
    Message(Msg, u64),
    /// Поток ждёт; результат положит тот, кто его разбудит.
    Blocked,
}

impl Flow {
    /// Готово без значений: x0 = 0.
    pub const OK: Flow = Flow::Done {
        status: 0,
        values: [0; 2],
        n: 0,
    };

    pub const fn done(status: i64, values: [u64; 2], n: usize) -> Flow {
        Flow::Done { status, values, n }
    }

    /// Записать итог в кадр текущего потока (у `Blocked` итога нет).
    pub fn write(&self, f: &mut TrapFrame) {
        match self {
            Flow::Done { status, values, n } => {
                wait::write_result(f, *status, &values[..(*n).min(values.len())]);
            }
            Flow::Message(msg, badge) => deliver(f, msg, *badge),
            Flow::Blocked => {}
        }
    }
}

fn home(id: u32) -> Option<usize> {
    thread::get(id).and_then(|t| t.home())
}

/// Забрать получателя: сначала ждущего на этом ЦП-ядре, затем любого.
fn take_receiver(q: &mut Queues) -> Option<wait::Claimed> {
    let me = percore::current_index();
    q.receivers
        .take_claim(|r| {
            if home(r) == me {
                wait::claim(r, wait::RECV)
            } else {
                None
            }
        })
        .or_else(|| q.receivers.take_claim(|r| wait::claim(r, wait::RECV)))
}

/// `call` и `send`: отправить сообщение `msg` с бэджем `badge` от текущего `me`.
/// `reply` — ждать ответа (`call`); `block` — ждать получателя, если его нет.
pub fn send(
    ep_id: u32,
    badge: u64,
    me: u32,
    msg: Msg,
    reply: bool,
    block: bool,
) -> Result<Flow, Error> {
    send_ex(ep_id, badge, me, msg, reply, block, true)
}

/// Вызов от имени ядра (исключение потока, раздел 8.4): ждать ответа, без одалживания
/// контекста. `Ok` — поток ждёт обработчика.
pub fn send_from_kernel(ep_id: u32, badge: u64, me: u32, msg: Msg) -> Result<(), Error> {
    send_ex(ep_id, badge, me, msg, true, true, false).map(|_| ())
}

#[allow(clippy::too_many_arguments)]
fn send_ex(
    ep_id: u32,
    badge: u64,
    me: u32,
    msg: Msg,
    reply: bool,
    block: bool,
    donate: bool,
) -> Result<Flow, Error> {
    let e = ep(ep_id).ok_or(Error::PeerClosed)?;
    if reply {
        crate::trace::trace!(ipc::call { client: me, endpoint: ep_id, fast: 0u8 });
    }
    loop {
        let mut q = e.q.lock();
        let Some(mut r) = take_receiver(&mut q) else {
            if let Some(rr) = take_ring_recv(&mut q) {
                drop(q);
                if thread_to_ring(ep_id, rr, me, &msg, badge, reply) {
                    if reply && msg.extra!=0 {
                        release_thread(me);
                    }
                    return Ok(if reply { Flow::Blocked } else { Flow::OK });
                }
                continue;
            }
            if !block {
                return Err(Error::WouldBlock);
            }
            // Ждать получателя: сообщение остаётся в собственных регистрах.
            let ticket = q.next_ticket();
            if let Some(t) = thread::get(me) {
                t.wait_key.store(badge, Ordering::Relaxed);
                t.wait_ticket.store(ticket, Ordering::Relaxed);
            }
            wait::prepare(me, if reply { wait::CALL } else { wait::SEND }, ep_id);
            q.senders.push_back(me);
            drop(q);
            sched::block_current(me);
            return Ok(Flow::Blocked);
        };
        drop(q);
        let rid = r.tid();
        if let Err(e) = Source::Thread(me).receive(rid, msg.extra) {
            r.set_result(e.status(), &[]);
            wait::finish(r);
            continue;
        }
        let (from, to) = (thread_ident(me), thread_ident(rid));
        let mut out = msg;
        give(from, to, &mut out);
        deliver(r.frame(), &out, badge);
        let local = home(rid) == percore::current_index();
        if reply {
            // Получатель забран и не исполняется: право ответа ставится до его запуска.
            let link = Link::new(me, wait::prepare(me, wait::REPLY, ep_id));
            if let Some(t) = thread::get(rid) {
                t.reply_to.store(link.0, Ordering::Release);
            }
            let woken = match wait::ready(r) {
                Ok(w) => w,
                Err(r) => {
                    // Получатель снят, пока мы писали: вызов достанется следующему.
                    if let Some(t) = thread::get(rid) {
                        t.reply_to.store(Link::NONE.0, Ordering::Relaxed);
                    }
                    abort(from, to, &msg, &out);
                    wait::abandon(r);
                    unblock_self(link);
                    continue;
                }
            };
            commit(from, &msg, &out);
            if msg.extra!=0 {
                release_thread(me);
            }
            if local && donate {
                // Быстрый путь: сервер исполняется вместо клиента, на его контексте.
                sched::handoff(me, rid, Some(link));
            } else {
                sched::block_current(me);
                sched::wake(rid);
            }
            woken.release();
            return Ok(Flow::Blocked);
        }
        if let Some(t) = thread::get(rid) {
            t.reply_to.store(Link::NONE.0, Ordering::Release);
        }
        wait::finish(r);
        commit(from, &msg, &out);
        return Ok(Flow::OK);
    }
}

/// Отменить подготовленное ожидание текущего потока (вызов не состоялся).
fn unblock_self(link: Link) {
    if let Some(c) = wait::claim_link(link, wait::REPLY) {
        // Это текущий поток: в очередь его не ставят — он и так исполняется.
        match wait::ready(c) {
            Ok(w) => w.release(),
            Err(c) => wait::abandon(c),
        }
    }
}

/// Ответить клиенту, ждущему ответа `me`. `then_recv` — сразу ждать следующее
/// сообщение (место клиенту возвращается через быстрый путь), иначе `me` продолжает.
fn reply_part(me: u32, msg: &Msg, then_recv: bool) -> Result<(), Error> {
    let t = thread::get(me).ok_or(Error::Internal)?;
    let from = thread_ident(me);
    let link = match Client::decode(t.reply_to.swap(Link::NONE.0, Ordering::AcqRel)) {
        None => return Err(Error::BadState),
        Some(Client::Thread(link)) => link,
        // Клиент — заявка кольца: ответ — в её буфер; контекста она не одалживала.
        Some(Client::Ring(o)) => {
            reply_to_ring(from, o, msg, Source::Thread(me));
            return Ok(());
        }
    };
    let client = link.tid();
    crate::trace::trace!(ipc::reply { server: me, client, fast: 0u8 });
    let donated = Link(t.donor.load(Ordering::Acquire)) == link;
    // Забрать можно только то самое ожидание: слот клиента мог уйти другому потоку.
    let Some(mut c) = wait::claim_link(link, wait::REPLY) else {
        // Клиент снят — ответ некому; одолженное место тоже уже не вернуть.
        t.donor.store(Link::NONE.0, Ordering::Release);
        return Ok(());
    };
    if in_exception(client) {
        // Решение обработчика исключения, а не сообщение: регистры потока не трогаются, и
        // capabilities остаются у обработчика.
        crate::excmsg::on_reply(c, msg);
        return Ok(());
    }
    let to = thread_ident(client);
    let mut out = *msg;
    if let Err(e) = Source::Thread(me).receive(client, msg.extra) {
        // Право ответа уже использовано. Клиенту — ошибка, все
        // дескрипторы остаются у сервера, контекст вернётся как обычно.
        out.strip();
        c.set_result(e.status(), &[]);
    } else {
        give(from, to, &mut out);
        deliver(c.frame(), &out, 0);
    }
    let woken = match wait::ready(c) {
        Ok(w) => w,
        Err(c) => {
            abort(from, to, msg, &out);
            wait::abandon(c);
            t.donor.store(Link::NONE.0, Ordering::Release);
            return Ok(());
        }
    };
    commit(from, msg, &out);
    if donated && home(client) == percore::current_index() {
        sched::handoff(me, client, None);
        if !then_recv {
            // Сервер продолжает на своей сущности.
            sched::enqueue_local(me);
        }
    } else {
        t.donor.store(Link::NONE.0, Ordering::Release);
        sched::wake(client);
    }
    woken.release();
    Ok(())
}

/// Ответить без ожидания следующего сообщения.
pub fn reply(me: u32, msg: Msg) -> Result<Flow, Error> {
    reply_part(me, &msg, false)?;
    Ok(Flow::OK)
}

/// Ждать сообщение (после ответа, если `reply` есть).
pub fn recv(ep_id: u32, me: u32, reply: Option<Msg>) -> Result<Flow, Error> {
    let e = ep(ep_id).ok_or(Error::PeerClosed)?;
    match reply {
        // Ответ без клиента (первый вызов цикла сервера) — не ошибка для reply_recv.
        Some(msg) => match reply_part(me, &msg, true) {
            Ok(()) | Err(Error::BadState) => {}
            Err(err) => return Err(err),
        },
        // Новое сообщение без ответа на прежнее: прежний клиент ответа уже не дождётся.
        None => drop_reply_right(me),
    }
    let (mut s, kind) = loop {
        let mut q = e.q.lock();
        match take_sender(&mut q, ep_id) {
            None => {
                wait::prepare(me, wait::RECV, ep_id);
                q.receivers.push_front(me);
                drop(q);
                sched::block_current(me);
                return Ok(Flow::Blocked);
            }
            Some(Sender::Thread(s, kind)) => break (s, kind),
            Some(Sender::Ring(rs)) => {
                drop(q);
                // Отправителя-заявку успели отменить — сообщения нет, следующий.
                if !ring::begin(rs.origin) {
                    continue;
                }
                let mut out = rs.msg.head;
                if let Err(e) = rs.msg.source().receive(me, out.extra) {
                    requeue_ring(ep_id, rs);
                    return recv_error(me, e);
                }
                give(rs.owner, thread_ident(me), &mut out);
                commit(rs.owner, &rs.msg.head, &out);
                if let Some(t) = thread::get(me) {
                    let to = if rs.call {
                        Client::Ring(rs.origin).encode()
                    } else {
                        Link::NONE.0
                    };
                    t.reply_to.store(to, Ordering::Release);
                }
                sent(rs.origin, rs.call);
                if !runnable_queued(me) {
                    sched::enqueue_local(me);
                }
                return Ok(Flow::Message(out, rs.badge));
            }
        }
    };
    let sid = s.tid();
    let badge = thread::get(sid).map_or(0, |t| t.wait_key.load(Ordering::Relaxed));
    let msg = if in_exception(sid) {
        crate::excmsg::stored_msg(&s)
    } else {
        Msg::from_frame(s.frame())
    };
    if let Err(e) = Source::Thread(sid).receive(me, msg.extra) {
        requeue_thread(ep_id, s, kind);
        return recv_error(me, e);
    }
    // В регистры `me` сообщение кладёт диспетчер вызова — доставка уже не сорвётся.
    let from = thread_ident(sid);
    let mut out = msg;
    give(from, thread_ident(me), &mut out);
    commit(from, &msg, &out);
    if msg.extra!=0 {
        release_thread(sid);
    }
    if kind == wait::CALL {
        // Теперь отправитель ждёт ответа `me` — в том же ожидании, с тем же номером.
        if let Some(t) = thread::get(me) {
            t.reply_to
                .store(Link::new(sid, wait::seq_of(sid)).0, Ordering::Release);
        }
        wait::rewait(s, wait::REPLY);
    } else {
        // Результат его `send`.
        s.frame().x[0] = 0;
        wait::finish(s);
    }
    // Если ответ отдал место клиенту, сервер продолжает на своей сущности.
    if !runnable_queued(me) {
        sched::enqueue_local(me);
    }
    // Само сообщение кладёт в регистры `me` диспетчер вызова.
    Ok(Flow::Message(out, badge))
}

fn recv_error(me: u32, e: Error) -> Result<Flow, Error> {
    if !runnable_queued(me) {
        sched::enqueue_local(me);
    }
    Err(e)
}

fn runnable_queued(id: u32) -> bool {
    sched::is_queued(id)
}

/// Быстрый путь `IPC_CALL` (6.4) — общий случай: получатель уже ждёт на этом ЦП-ядре,
/// очередь отправителей пуста, сообщение целиком в регистрах, capabilities не передаются,
/// capability точки входа выдана без отзывателей. Пока путь не уверен, что справится сам,
/// он ничего не меняет и отвечает `None` — тогда обычный путь (он же сообщит об ошибке).
/// Ответ — кадр потока, в который вернуться.
///
/// Объект держит сама capability: блокировка очереди точки входа берётся под блокировкой
/// CSpace (порядок CSpace → объект), и закрыть capability до неё нельзя — счётчики ссылок
/// не нужны. Получатель живёт на этом ЦП-ядре: снять его может только оно само, вне
/// вызова, — ссылка на поток тоже не нужна.
#[inline(always)]
pub fn fast_call(here: percore::Here, frame: &TrapFrame) -> Option<*mut TrapFrame> {
    let info = MsgInfo::decode(frame.x[8]).filter(|i| i.caps == 0)?;
    let h = Handle::from_raw(frame.x[0])?;
    let sw = sched::begin_direct(here, frame)?;
    let me = sw.me();
    let p = process::get(thread::get(me)?.process.load(Ordering::Relaxed))?;
    if !p.is_alive() {
        return None;
    }
    let cs = p.cspace.lock_masked();
    let (obj, badge) = cs.lookup_fast(h, ObjKind::Endpoint, Rights::WRITE)?;
    let e = ep(obj.id)?;
    let mut q = e.q.lock_masked();
    drop(cs);
    // Пока получатель ждёт, отправителей в очереди нет — ни потоков, ни заявок колец (они
    // забрали бы его); проверка — страховка того же обычного пути.
    if !q.senders.is_empty() {
        return None;
    }
    // Сервер держит обработчик на каждом ЦП-ядре (11.1): вызов берёт ждущего на ЦП-ядре
    // клиента, где бы он ни стоял в очереди (из ждущих там — последний пришедший, LIFO).
    // Найденного отцепляем по его предшественнику, без второго прохода: очередь под той же
    // блокировкой и занята заёмом `found` (AID Labs, H13).
    let found = q.receivers.find_mut(|r| home(r) == Some(here.index()))?;
    let r = found.id();
    let rt = thread::get(r)?;
    if !process::is_alive(rt.process.load(Ordering::Relaxed)) {
        return None;
    }
    let mut rc = wait::claim_local(r, wait::RECV)?;
    found.unlink();
    drop(q);
    // Получатель наш — дальше без отказов.
    crate::trace::trace!(here => ipc::call { client: me, endpoint: obj.id, fast: 1u8 });
    let words = message_words(frame);
    deliver(
        rc.frame(),
        &Msg {
            info,
            words,
            extra: 0,
        },
        badge,
    );
    let link = Link::new(me, wait::prepare(me, wait::REPLY, obj.id));
    rt.reply_to.store(link.0, Ordering::Release);
    Some(sw.switch(wait::ready_local(rc), Some(link)))
}

/// Быстрый путь `IPC_REPLY_RECV` — общий случай: клиент ждёт ответа на этом ЦП-ядре и
/// одолжил серверу свой контекст, сообщения на точке входа нет (сервер сразу встаёт
/// ждать), ответ целиком в регистрах. Условия и отказ — как у `fast_call`.
#[inline(always)]
pub fn fast_reply_recv(here: percore::Here, frame: &TrapFrame) -> Option<*mut TrapFrame> {
    let info = MsgInfo::decode(frame.x[8]).filter(|i| i.caps == 0)?;
    let h = Handle::from_raw(frame.x[0])?;
    let sw = sched::begin_direct(here, frame)?;
    let me = sw.me();
    let t = thread::get(me)?;
    let link = Link(t.reply_to.load(Ordering::Acquire));
    if link.is_none() || Link(t.donor.load(Ordering::Acquire)) != link {
        return None;
    }
    let client = link.tid();
    let ct = thread::get(client)?;
    if ct.home() != Some(here.index())
        || ct.in_exception.load(Ordering::Acquire)
        || !process::is_alive(ct.process.load(Ordering::Relaxed))
    {
        return None;
    }
    let p = process::get(t.process.load(Ordering::Relaxed))?;
    if !p.is_alive() {
        return None;
    }
    let cs = p.cspace.lock_masked();
    let (obj, _) = cs.lookup_fast(h, ObjKind::Endpoint, Rights::READ)?;
    let e = ep(obj.id)?;
    let mut q = e.q.lock_masked();
    drop(cs);
    if !q.senders.is_empty() || q.ring_sends != 0 {
        return None;
    }
    let mut cc = wait::claim_link_local(link, wait::REPLY)?;
    // Клиент наш — дальше без отказов. Ответ — из регистров сервера, пока сервер не встал
    // в очередь получателей (тогда его кадр может забрать отправитель с другого ЦП-ядра).
    t.reply_to.store(Link::NONE.0, Ordering::Release);
    crate::trace::trace!(here => ipc::reply { server: me, client, fast: 1u8 });
    let words = message_words(frame);
    deliver(
        cc.frame(),
        &Msg {
            info,
            words,
            extra: 0,
        },
        0,
    );
    wait::prepare(me, wait::RECV, obj.id);
    q.receivers.push_front(me);
    drop(q);
    Some(sw.switch(wait::ready_local(cc), None))
}

/// Снятие потока: забрать его из ожидания и убрать из очереди объекта. `Some` — был в
/// ожидании (и теперь забран вызывающим).
pub fn cancel_wait(id: u32) -> Option<wait::Claimed> {
    let t = thread::get(id)?;
    let (claimed, kind) = wait::claim_any(id)?;
    let on = t.blocked_on.load(Ordering::Relaxed);
    // Очередь — по слоту, а не только живой точки входа: её освобождение могло не забрать
    // этот поток (его уже забрали мы), и запись не должна остаться в очереди слота.
    match kind {
        wait::SEND | wait::CALL => {
            if let Some(e) = EPS.get(on as usize) {
                e.q.lock().senders.remove(id);
            }
        }
        wait::RECV => {
            if let Some(e) = EPS.get(on as usize) {
                e.q.lock().receivers.remove(id);
            }
        }
        wait::NOTIFY => crate::notify::remove(on, id),
        wait::PORT => crate::port::remove(on, id),
        wait::ADDR => crate::waitaddr::remove(on, id),
        wait::CHANNEL => crate::channel::remove(on, id),
        wait::RING => crate::ring::remove(on, id),
        // Сон и пейджер без списка в объекте. Пробуждение проверяет
        // номер ожидания. Таймаут сна снимется при возврате в очередь.
        wait::SLEEP | wait::PAGER => {}
        _ => {}
    }
    Some(claimed)
}

/// Поток ушёл, не ответив: его клиенту — `PEER_CLOSED`.
pub fn server_died(id: u32) {
    drop_reply_right(id);
}

/// Право ответа потока `id` пропадает без ответа: клиенту — `PEER_CLOSED` (поток в
/// исключении — его процесс завершается, решения не будет).
fn drop_reply_right(id: u32) {
    let Some(t) = thread::get(id) else {
        return;
    };
    t.donor.store(Link::NONE.0, Ordering::Release);
    if let Some(client) = Client::decode(t.reply_to.swap(Link::NONE.0, Ordering::AcqRel)) {
        abandon_client(client);
    }
}

/// Ответа клиенту `client` не будет (сервер ушёл, кольцо-сервер разобрано): потоку —
/// `PEER_CLOSED` (в исключении — его процесс завершается, решения не будет), заявке —
/// последнее завершение `PEER_CLOSED`.
pub fn abandon_client(client: Client) {
    match client {
        Client::Thread(link) => {
            let Some(mut c) = wait::claim_link(link, wait::REPLY) else {
                return;
            };
            if in_exception(c.tid()) {
                crate::excmsg::abandoned(c);
                return;
            }
            c.set_result(Error::PeerClosed.status(), &[]);
            wait::finish(c);
        }
        Client::Ring(o) => {
            ring::end(o, Error::PeerClosed);
        }
    }
}

/// `a` встал в очередь раньше `b` (номера идут по кругу).
fn before(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

fn ticket_of(t: u32) -> u32 {
    thread::get(t).map_or(0, |t| t.wait_ticket.load(Ordering::Relaxed))
}

/// Самый ранний отправитель-заявка точки входа `ep`: место в запасе и номер в очереди.
fn first_ring_send(sends: &[RingSend; RING_SENDS], ep: u32) -> Option<(usize, u32)> {
    let mut best: Option<(usize, u32)> = None;
    for (i, s) in sends.iter().enumerate() {
        if s.used && s.ep == ep && best.is_none_or(|(_, t)| before(s.ticket, t)) {
            best = Some((i, s.ticket));
        }
    }
    best
}

/// Поставить отправителя-заявку в очередь точки входа (под её блокировкой). Запас пуст —
/// `NO_RESOURCES`.
fn push_ring_send(q: &mut Queues, s: RingSend) -> Result<(), Error> {
    let mut sends = SENDS.lock();
    let slot = sends
        .iter_mut()
        .find(|x| !x.used)
        .ok_or(Error::NoResources)?;
    *slot = s;
    q.ring_sends += 1;
    Ok(())
}

/// Вынуть самого раннего отправителя-заявку точки входа `ep` (под её блокировкой).
fn take_ring_send(q: &mut Queues, ep: u32) -> Option<RingSend> {
    if q.ring_sends == 0 {
        return None;
    }
    let mut sends = SENDS.lock();
    let (i, _) = first_ring_send(&sends, ep)?;
    q.ring_sends -= 1;
    Some(core::mem::replace(&mut sends[i], RingSend::FREE))
}

/// Вынуть получателя-заявку (под блокировкой точки входа).
fn take_ring_recv(q: &mut Queues) -> Option<RingRecv> {
    let r = q.ring_recvs.iter_mut().find(|r| r.used)?;
    Some(core::mem::replace(r, RingRecv::FREE))
}

/// Вернуть многократного получателя-заявку после доставки; места нет (его заняли) — он
/// кончается `NO_RESOURCES`, точки входа нет — `PEER_CLOSED`.
fn put_ring_recv(ep_id: u32, rr: RingRecv) {
    let placed = match ep(ep_id) {
        None => Err(Error::PeerClosed),
        Some(e) => {
            let mut q = e.q.lock();
            match q.ring_recvs.iter_mut().find(|r| !r.used) {
                Some(slot) => {
                    *slot = rr;
                    Ok(())
                }
                None => Err(Error::NoResources),
            }
        }
    };
    if let Err(e) = placed {
        ring::end(rr.origin, e);
    }
}

/// Отправитель, вынутый из очереди: поток (забранный; `SEND` или `CALL`) или заявка кольца.
enum Sender {
    Thread(wait::Claimed, u32),
    Ring(RingSend),
}

/// Вынуть самого раннего отправителя: потоки и заявки — по номерам постановки (под
/// блокировкой точки входа).
fn take_sender(q: &mut Queues, ep: u32) -> Option<Sender> {
    let ring_ticket = if q.ring_sends == 0 {
        None
    } else {
        first_ring_send(&SENDS.lock(), ep).map(|(_, t)| t)
    };
    let ring_first = match (ring_ticket, q.senders.first()) {
        (Some(r), Some(t)) => before(r, ticket_of(t)),
        (Some(_), None) => true,
        (None, _) => false,
    };
    if !ring_first
        && let Some((c, kind)) = q.senders.take_claim(|s| {
            wait::claim(s, wait::CALL)
                .map(|c| (c, wait::CALL))
                .or_else(|| wait::claim(s, wait::SEND).map(|c| (c, wait::SEND)))
        })
    {
        return Some(Sender::Thread(c, kind));
    }
    take_ring_send(q, ep).map(Sender::Ring)
}

/// Сообщение отправителя-заявки `o` взято: `IPC_SEND` — завершение, `IPC_CALL` — ждать
/// ответа.
fn sent(o: Origin, call: bool) {
    if call {
        ring::to_reply(o);
    } else {
        ring::deliver(o, 0, 0, [0, 0]);
    }
}

/// Метка, число слов и capabilities сообщения — как старшие биты x8.
fn info_word(msg: &Msg) -> u64 {
    if msg.extra == 0 {
        msg.info.encode()
    } else {
        msg.info
            .encode_extended(usize::from(msg.extra))
            .expect("проверенная длина IPC")
    }
}

/// Положить сообщение в буфер `b` (память процесса `b.owner`, раскладка
/// `ring::MSG_BUF_BYTES`): метка, число слов и capabilities, бэдж, право ответа, слова
/// данных и номера capabilities (дальше — нули).
fn write_msg(
    b: ring::Buffer,
    msg: &Msg,
    badge: u64,
    token: u64,
    source: Source<'_>,
) -> Result<(), Error> {
    use aid_abi::ring::{BUF_DATA, MSG_BUF_BYTES};
    if b.size < MSG_BUF_BYTES + u64::from(msg.extra) * 8 {
        return Err(Error::BufferTooSmall);
    }
    let mut bytes = [0u8; MSG_BUF_BYTES as usize];
    for (k, w) in [info_word(msg), badge, token].into_iter().enumerate() {
        bytes[8 * k..8 * k + 8].copy_from_slice(&w.to_le_bytes());
    }
    let n = msg.cap_words().end;
    for (k, w) in msg.words[..n].iter().enumerate() {
        let at = BUF_DATA as usize + 8 * k;
        bytes[at..at + 8].copy_from_slice(&w.to_le_bytes());
    }
    // Буферы — в памяти кольца-получателя, возможно чужого процесса: не разобрать её, пока
    // пишем; номер процесса группы ушёл другому — писать некуда.
    if !b.owner.pin_aspace() {
        return Err(Error::BadState);
    }
    let r =
        b.va.checked_add(MSG_BUF_BYTES)
            .ok_or(Error::OutOfRange)
            .and_then(|at| source.write(b.owner.pid, at, msg.extra))
            .and_then(|()| crate::user::write_user(b.owner.pid, b.va, &bytes));
    process::unpin_aspace(b.owner.pid);
    r
}

/// Итог доставки получателю-заявке.
enum Taken {
    /// Сообщение в буфере и объявлено завершением; `rearm` — многократный получатель ждёт
    /// следующее.
    Delivered { rearm: bool },
    /// Не взято: заявки нет, буфера нет, записать некуда — сообщение у отправителя.
    NotTaken,
}

/// Сообщение, уже лежащее в буфере получателя-заявки, но ещё не объявленное завершением:
/// получатель помечен (отмена ждёт объявления), право ответа выдано.
struct Placed {
    o: Origin,
    slot: u32,
    info: u64,
}

/// Положить сообщение `msg` (бэдж `badge`) в буфер получателя-заявки `rr`, не объявляя его;
/// `client` — отправитель ждёт ответа: право ответа — в кольце получателя, его метка — в
/// буфере. `None` — не вышло (заявки нет, буфера нет, записать некуда): сообщение у
/// отправителя, а получатель, если он жив, кончается ошибкой.
fn place(
    rr: RingRecv,
    client: Option<Client>,
    from: Ident,
    msg: &Msg,
    badge: u64,
    source: Source<'_>,
) -> Option<Placed> {
    let o = rr.origin;
    let token = match client.map(|c| ring::grant_reply(o, c)) {
        None => 0,
        Some(Ok(t)) => t,
        Some(Err(Error::NoResources)) => {
            ring::end(o, Error::NoResources);
            return None;
        }
        Some(Err(_)) => return None,
    };
    let revoke = || {
        if token != 0 {
            ring::revoke_reply(o, token);
        }
    };
    let b = match ring::msg_buffer(o) {
        Ok(b) => b,
        Err(NoBuffer::Gone) => {
            revoke();
            return None;
        }
        Err(NoBuffer::Fail(e)) => {
            revoke();
            ring::end(o, e);
            return None;
        }
    };
    // Capabilities — процессу, в памяти которого буферы; запись сорвалась — копии
    // убираются, и сообщение с capabilities остаётся за отправителем.
    let mut out = *msg;
    give(from, b.owner, &mut out);
    if let Err(e) = write_msg(b, &out, badge, token, source) {
        abort(from, b.owner, msg, &out);
        revoke();
        ring::fail_buffer(o, b.slot, e, [0, 0]);
        return None;
    }
    commit(from, msg, &out);
    Some(Placed {
        o,
        slot: b.slot,
        info: info_word(&out),
    })
}

/// Объявить положенное сообщение завершением — кладётся всегда (отменённой во время
/// доставки — без `MORE`). `true` — многократный получатель ждёт следующее.
fn announce(p: Placed) -> bool {
    ring::deliver(p.o, 0, aid_abi::ring::BUFFER, [p.info, u64::from(p.slot)]) == Outcome::Rearm
}

/// Доставить сообщение получателю-заявке целиком: положить и объявить. Отправитель, ждущий
/// ответа, должен уже ждать его: ответ может прийти сразу после объявления.
fn to_ring_receiver(
    rr: RingRecv,
    client: Option<Client>,
    from: Ident,
    msg: &Msg,
    badge: u64,
    source: Source<'_>,
) -> Taken {
    match place(rr, client, from, msg, badge, source) {
        Some(p) => Taken::Delivered { rearm: announce(p) },
        None => Taken::NotTaken,
    }
}

/// Сообщение текущего потока `me` — получателю-заявке `rr`. `call`: поток встаёт ждать
/// ответа до доставки (ответ может прийти сразу), не вышло — ожидание отменяется. `true` —
/// доставлено.
fn thread_to_ring(ep_id: u32, rr: RingRecv, me: u32, msg: &Msg, badge: u64, call: bool) -> bool {
    let client = call.then(|| Client::Thread(Link::new(me, wait::prepare(me, wait::REPLY, ep_id))));
    match to_ring_receiver(rr, client, thread_ident(me), msg, badge, Source::Thread(me)) {
        Taken::Delivered { rearm } => {
            if call {
                sched::block_current(me);
            }
            if rearm {
                put_ring_recv(ep_id, rr);
                pump(ep_id);
            }
            true
        }
        Taken::NotTaken => {
            if call {
                wait::cancel(me);
            }
            false
        }
    }
}

/// Отдать ждущих отправителей получателям-заявкам — по порядку постановки, пока есть и те и
/// другие. Звать без блокировок: доставка трогает память процессов и кольца.
fn pump(ep_id: u32) {
    let Some(e) = ep(ep_id) else {
        return;
    };
    loop {
        let (rr, sender) = {
            let mut q = e.q.lock();
            let Some(rr) = take_ring_recv(&mut q) else {
                return;
            };
            let Some(sender) = take_sender(&mut q, ep_id) else {
                if let Some(slot) = q.ring_recvs.iter_mut().find(|r| !r.used) {
                    *slot = rr;
                }
                return;
            };
            (rr, sender)
        };
        deliver_sender(ep_id, rr, sender);
    }
}

/// Доставить сообщение отправителя `sender` получателю-заявке `rr`. Не вышло — отправитель
/// возвращается в голову очереди.
fn deliver_sender(ep_id: u32, rr: RingRecv, sender: Sender) {
    match sender {
        Sender::Thread(mut s, kind) => {
            let sid = s.tid();
            let badge = thread::get(sid).map_or(0, |t| t.wait_key.load(Ordering::Relaxed));
            let msg = if in_exception(sid) {
                crate::excmsg::stored_msg(&s)
            } else {
                Msg::from_frame(s.frame())
            };
            // Ожидание отправителя то же: ответ заберёт его по этому номеру.
            let client =
                (kind == wait::CALL).then(|| Client::Thread(Link::new(sid, wait::seq_of(sid))));
            let Some(p) = place(
                rr,
                client,
                thread_ident(sid),
                &msg,
                badge,
                Source::Thread(sid),
            ) else {
                requeue_thread(ep_id, s, kind);
                return;
            };
            // Отправитель ждёт ответа до объявления: сервер-кольцо может ответить сразу.
            if msg.extra!=0 {
                release_thread(sid);
            }
            if kind == wait::CALL {
                wait::rewait(s, wait::REPLY);
            } else {
                s.frame().x[0] = 0;
                wait::finish(s);
            }
            if announce(p) {
                put_ring_recv(ep_id, rr);
            }
        }
        Sender::Ring(rs) => {
            // Отправителя успели отменить — сообщения нет; получатель ждёт дальше.
            if !ring::begin(rs.origin) {
                put_ring_recv(ep_id, rr);
                return;
            }
            let client = rs.call.then_some(Client::Ring(rs.origin));
            match to_ring_receiver(
                rr,
                client,
                rs.owner,
                &rs.msg.head,
                rs.badge,
                rs.msg.source(),
            ) {
                Taken::Delivered { rearm } => {
                    sent(rs.origin, rs.call);
                    if rearm {
                        put_ring_recv(ep_id, rr);
                    }
                }
                Taken::NotTaken => requeue_ring(ep_id, rs),
            }
        }
    }
}

/// Вернуть забранного отправителя-поток в голову очереди (доставить не вышло); точки входа
/// уже нет — ему `PEER_CLOSED`.
fn requeue_thread(ep_id: u32, s: wait::Claimed, kind: u32) {
    let sid = s.tid();
    let s = match ep(ep_id) {
        Some(e) => {
            let mut q = e.q.lock();
            q.senders.push_front(sid);
            wait::rewait(s, kind);
            return;
        }
        None => s,
    };
    if in_exception(sid) {
        crate::excmsg::abandoned(s);
        return;
    }
    let mut s = s;
    if s.frame().x[8] & aid_abi::ipc::EXTENDED != 0 {
        release_thread(sid);
    }
    s.set_result(Error::PeerClosed.status(), &[]);
    wait::finish(s);
}

/// Вернуть отправителя-заявку в очередь (доставить не вышло); отменённую тем временем —
/// снять. Вернуть некуда — её последнее завершение `PEER_CLOSED`.
fn requeue_ring(ep_id: u32, rs: RingSend) {
    let origin = rs.origin;
    let back = ep(ep_id).is_some_and(|e| push_ring_send(&mut e.q.lock(), rs).is_ok());
    if !back {
        ring::end(origin, Error::PeerClosed);
        return;
    }
    if ring::unbusy(origin) {
        cancel_req(ep_id, origin);
    }
}

/// `IPC_SEND`/`IPC_CALL` из кольца: заявка `o` процесса `pid` (уже заведена, у `IPC_CALL` —
/// с буфером под ответ) — отправитель точки входа `ep_id`. Получатель ждёт — сообщение ему
/// сразу; нет — заявка встаёт в очередь отправителей с копией сообщения (capabilities
/// останутся в CSpace `pid` до доставки). Пока сообщение доставляется, заявка помечена:
/// отмена объявит то, что уже случилось.
pub fn ring_send(
    ep_id: u32,
    badge: u64,
    o: Origin,
    pid: u32,
    packet: RingMsg,
    call: bool,
) -> Result<(), Error> {
    let msg = &packet.head;
    let e = ep(ep_id).ok_or(Error::PeerClosed)?;
    // Заявку успели отменить — сообщения нет (`CANCELLED` уже положено).
    if !ring::begin(o) {
        return Ok(());
    }
    let from = Ident::of(pid);
    loop {
        let mut q = e.q.lock();
        if let Some(mut r) = take_receiver(&mut q) {
            drop(q);
            if let Err(e) = packet.source().receive(r.tid(), msg.extra) {
                r.set_result(e.status(), &[]);
                wait::finish(r);
                continue;
            }
            let mut out = *msg;
            give(from, thread_ident(r.tid()), &mut out);
            deliver(r.frame(), &out, badge);
            if let Some(t) = thread::get(r.tid()) {
                let to = if call {
                    Client::Ring(o).encode()
                } else {
                    Link::NONE.0
                };
                t.reply_to.store(to, Ordering::Release);
            }
            wait::finish(r);
            commit(from, msg, &out);
            sent(o, call);
            return Ok(());
        }
        if let Some(rr) = take_ring_recv(&mut q) {
            drop(q);
            match to_ring_receiver(
                rr,
                call.then_some(Client::Ring(o)),
                from,
                msg,
                badge,
                packet.source(),
            ) {
                Taken::Delivered { rearm } => {
                    sent(o, call);
                    if rearm {
                        put_ring_recv(ep_id, rr);
                        pump(ep_id);
                    }
                    return Ok(());
                }
                Taken::NotTaken => continue,
            }
        }
        // Получателей нет — в очередь отправителей, по порядку с потоками.
        let ticket = q.next_ticket();
        let queued = push_ring_send(
            &mut q,
            RingSend {
                used: true,
                ep: ep_id,
                ticket,
                origin: o,
                owner: from,
                badge,
                call,
                msg: packet,
            },
        );
        drop(q);
        // Отменили, пока ставили, — снять из очереди (`CANCELLED` положено).
        if ring::unbusy(o) && queued.is_ok() {
            cancel_req(ep_id, o);
        }
        return queued;
    }
}

/// `IPC_TRY_SEND` из кольца (процесс `pid`): только получателю, который уже ждёт; иначе
/// `WOULD_BLOCK`.
pub fn ring_try_send(ep_id: u32, badge: u64, pid: u32, packet: &RingMsg) -> Result<(), Error> {
    let msg = &packet.head;
    let e = ep(ep_id).ok_or(Error::PeerClosed)?;
    let from = Ident::of(pid);
    loop {
        let mut q = e.q.lock();
        if let Some(mut r) = take_receiver(&mut q) {
            drop(q);
            if let Err(e) = packet.source().receive(r.tid(), msg.extra) {
                r.set_result(e.status(), &[]);
                wait::finish(r);
                continue;
            }
            let mut out = *msg;
            give(from, thread_ident(r.tid()), &mut out);
            deliver(r.frame(), &out, badge);
            if let Some(t) = thread::get(r.tid()) {
                t.reply_to.store(Link::NONE.0, Ordering::Release);
            }
            wait::finish(r);
            commit(from, msg, &out);
            return Ok(());
        }
        let Some(rr) = take_ring_recv(&mut q) else {
            return Err(Error::WouldBlock);
        };
        drop(q);
        if let Taken::Delivered { rearm } =
            to_ring_receiver(rr, None, from, msg, badge, packet.source())
        {
            if rearm {
                put_ring_recv(ep_id, rr);
                pump(ep_id);
            }
            return Ok(());
        }
    }
}

/// `IPC_RECV` из кольца: заявка `o` — получатель точки входа `ep_id`; отправители, уже
/// ждущие в очереди, — сразу ей.
pub fn arm_ring_recv(ep_id: u32, o: Origin) -> Result<(), Error> {
    let e = ep(ep_id).ok_or(Error::PeerClosed)?;
    {
        let mut q = e.q.lock();
        let slot = q
            .ring_recvs
            .iter_mut()
            .find(|r| !r.used)
            .ok_or(Error::NoResources)?;
        *slot = RingRecv {
            used: true,
            origin: o,
        };
    }
    pump(ep_id);
    Ok(())
}

/// `IPC_REPLY` из кольца процесса `pid`: ответ по праву с меткой `token` (из принятого
/// сообщения). Устаревшая или чужая метка — `BAD_STATE`, как ответ без клиента у вызова.
pub fn ring_reply(token: u64, pid: u32, packet: &RingMsg) -> Result<(), Error> {
    let msg = &packet.head;
    let from = Ident::of(pid);
    match ring::take_reply(token)? {
        Client::Thread(link) => {
            // Клиент снят — ответ некому.
            let Some(mut c) = wait::claim_link(link, wait::REPLY) else {
                return Ok(());
            };
            if in_exception(c.tid()) {
                // Решение обработчика исключения, а не сообщение: регистры не трогаются.
                crate::excmsg::on_reply(c, msg);
                return Ok(());
            }
            if let Err(e) = packet.source().receive(c.tid(), msg.extra) {
                c.set_result(e.status(), &[]);
                wait::finish(c);
                return Ok(());
            }
            let mut out = *msg;
            give(from, thread_ident(c.tid()), &mut out);
            deliver(c.frame(), &out, 0);
            wait::finish(c);
            commit(from, msg, &out);
        }
        Client::Ring(o) => reply_to_ring(from, o, msg, packet.source()),
    }
    Ok(())
}

/// Ответ отправителя `from` клиенту-заявке `o` (`IPC_CALL`) — в буфер, взятый при подаче;
/// заявки уже нет (отменили, кольцо разобрано) — ответ некуда класть.
fn reply_to_ring(from: Ident, o: Origin, msg: &Msg, source: Source<'_>) {
    let b = match ring::msg_buffer(o) {
        Ok(b) => b,
        Err(NoBuffer::Gone) => return,
        Err(NoBuffer::Fail(e)) => {
            ring::end(o, e);
            return;
        }
    };
    let mut out = *msg;
    give(from, b.owner, &mut out);
    if let Err(e) = write_msg(b, &out, 0, 0, source) {
        abort(from, b.owner, msg, &out);
        ring::fail_buffer(o, b.slot, e, [0, 0]);
        return;
    }
    commit(from, msg, &out);
    ring::deliver(
        o,
        0,
        aid_abi::ring::BUFFER,
        [info_word(&out), u64::from(b.slot)],
    );
}

/// Отменённая заявка `o`: снять её с точки входа `ep_id` — из получателей или из очереди
/// отправителей.
pub fn cancel_req(ep_id: u32, o: Origin) {
    let Some(e) = EPS.get(ep_id as usize) else {
        return;
    };
    let mut q = e.q.lock();
    for r in q.ring_recvs.iter_mut() {
        if r.used && r.origin == o {
            *r = RingRecv::FREE;
        }
    }
    let mut sends = SENDS.lock();
    for s in sends.iter_mut() {
        if s.used && s.ep == ep_id && s.origin == o {
            *s = RingSend::FREE;
            q.ring_sends = q.ring_sends.saturating_sub(1);
        }
    }
}

/// Кольцо `ring` поколения `version` разобрано: снять его заявки с точки входа `ep_id`.
pub fn cancel_ring(ep_id: u32, ring: u32, version: u32) {
    let Some(e) = EPS.get(ep_id as usize) else {
        return;
    };
    let mine = |o: &Origin| o.ring == ring && o.version == version;
    let mut q = e.q.lock();
    for r in q.ring_recvs.iter_mut() {
        if r.used && mine(&r.origin) {
            *r = RingRecv::FREE;
        }
    }
    let mut sends = SENDS.lock();
    for s in sends.iter_mut() {
        if s.used && s.ep == ep_id && mine(&s.origin) {
            *s = RingSend::FREE;
            q.ring_sends = q.ring_sends.saturating_sub(1);
        }
    }
}
