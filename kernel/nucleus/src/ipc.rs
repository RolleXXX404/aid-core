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

mod fast;
mod payload;
mod rings;
mod transfer;

pub use fast::{fast_call, fast_reply_recv};
pub use payload::{RingMsg, leased, pages, reap_payloads, release_thread};
pub use rings::{arm_ring_recv, cancel_req, cancel_ring, ring_reply, ring_send, ring_try_send};
pub use transfer::check;

use payload::Source;
use rings::{
    Sender, info_word, reply_to_ring, requeue_ring, requeue_thread, sent, take_ring_recv,
    take_ring_send, take_sender, thread_to_ring,
};
use transfer::{abort, commit, give};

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
