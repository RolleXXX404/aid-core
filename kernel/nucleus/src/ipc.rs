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
//! Порядок блокировок: точка входа — внутренняя (под ней не зовётся планировщик).

use core::sync::atomic::{AtomicU32, Ordering};

use aid_abi::Error;
use aid_abi::ipc::MsgInfo;
use aid_cap::{Handle, ObjKind, Rights};

use crate::arch::TrapFrame;
use crate::lock::SpinLock;
use crate::wait::{self, Link, WaitList};
use crate::{percore, process, sched, thread};

pub const MAX_ENDPOINTS: usize = 128;

const FREE: u32 = 0;
const LIVE: u32 = 1;

struct Queues {
    /// Отправители, ждущие получателя (FIFO): `send` и `call`.
    senders: WaitList,
    /// Получатели, ждущие сообщения (LIFO: последний пришедший — с самым тёплым кэшем).
    receivers: WaitList,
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
            q: SpinLock::new(Queues {
                senders: WaitList::new(),
                receivers: WaitList::new(),
            }),
        }
    }
}

static EPS: [Endpoint; MAX_ENDPOINTS] = [const { Endpoint::new() }; MAX_ENDPOINTS];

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

/// Последняя ссылка: все ждущие получают `PEER_CLOSED`, слот освобождается.
pub fn release(id: u32) {
    let Some(e) = ep(id) else {
        return;
    };
    if e.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
        return;
    }
    loop {
        let waiter = {
            let mut q = e.q.lock();
            q.senders
                .take_first(|t| wait::claim(t, wait::SEND) || wait::claim(t, wait::CALL))
                .or_else(|| q.receivers.take_first(|t| wait::claim(t, wait::RECV)))
        };
        let Some(t) = waiter else {
            break;
        };
        if in_exception(t) {
            crate::excmsg::abandoned(t);
            continue;
        }
        wait::set_result(t, Error::PeerClosed.status(), &[]);
        wait::finish(t);
    }
    e.state.store(FREE, Ordering::Release);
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
}

impl Msg {
    /// Из регистров потока (x1–x7, метка — старшие биты x8).
    ///
    /// # Safety
    /// Вызывающий владеет кадром потока (см. `thread::frame_mut`).
    unsafe fn from_thread(id: u32) -> Msg {
        // SAFETY: условия — в контракте.
        let f = unsafe { thread::frame_mut(id) };
        let info = MsgInfo::decode(f.x[8]).unwrap_or_default();
        Msg {
            info,
            words: message_words(f),
        }
    }
}

/// Слова сообщения из регистров x1–x7 — по регистру: memcpy на таких малых копиях
/// дороже самой копии.
#[inline(always)]
fn message_words(f: &TrapFrame) -> [u64; 7] {
    [f.x[1], f.x[2], f.x[3], f.x[4], f.x[5], f.x[6], f.x[7]]
}

/// Положить сообщение в регистры получателя: x0 = 0, x1–x7, метка в x8, бэдж в x9.
///
/// # Safety
/// Вызывающий владеет кадром получателя.
#[inline(always)]
unsafe fn deliver(to: u32, msg: &Msg, badge: u64) {
    // SAFETY: условия — в контракте.
    let f = unsafe { thread::frame_mut(to) };
    f.x[0] = 0;
    // Все семь слов, затем нули сверх длины — прямыми записями (переход по таблице):
    // memset/memcpy на таких малых копиях дороже самих копий.
    [f.x[1], f.x[2], f.x[3], f.x[4], f.x[5], f.x[6], f.x[7]] = msg.words;
    match msg.info.words {
        0 => [f.x[1], f.x[2], f.x[3], f.x[4], f.x[5], f.x[6], f.x[7]] = [0; 7],
        1 => [f.x[2], f.x[3], f.x[4], f.x[5], f.x[6], f.x[7]] = [0; 6],
        2 => [f.x[3], f.x[4], f.x[5], f.x[6], f.x[7]] = [0; 5],
        3 => [f.x[4], f.x[5], f.x[6], f.x[7]] = [0; 4],
        4 => [f.x[5], f.x[6], f.x[7]] = [0; 3],
        5 => [f.x[6], f.x[7]] = [0; 2],
        6 => f.x[7] = 0,
        _ => {}
    }
    f.x[8] = MsgInfo {
        caps: 0,
        ..msg.info
    }
    .encode();
    f.x[9] = badge;
}

/// Чем закончился вызов для текущего потока.
pub enum Flow {
    /// Регистры результата уже записаны.
    Written,
    /// Поток ждёт; результат положит тот, кто его разбудит.
    Blocked,
}

fn home(id: u32) -> Option<usize> {
    thread::get(id).and_then(|t| t.home())
}

/// Забрать получателя: сначала ждущего на этом ЦП-ядре, затем любого.
fn take_receiver(q: &mut Queues) -> Option<u32> {
    let me = percore::current_index();
    q.receivers
        .take_first(|r| home(r) == me && wait::claim(r, wait::RECV))
        .or_else(|| q.receivers.take_first(|r| wait::claim(r, wait::RECV)))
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
    loop {
        let mut q = e.q.lock();
        let Some(r) = take_receiver(&mut q) else {
            if !block {
                return Err(Error::WouldBlock);
            }
            // Ждать получателя: сообщение остаётся в собственных регистрах.
            if let Some(t) = thread::get(me) {
                t.wait_key.store(badge, Ordering::Relaxed);
            }
            wait::prepare(me, if reply { wait::CALL } else { wait::SEND }, ep_id);
            q.senders.push_back(me);
            drop(q);
            sched::block_current(me);
            return Ok(Flow::Blocked);
        };
        drop(q);
        // SAFETY: получатель забран (claim) — его кадр наш.
        unsafe { deliver(r, &msg, badge) };
        let local = home(r) == percore::current_index();
        if reply {
            // Получатель забран и не исполняется: право ответа ставится до его запуска.
            let link = Link::new(me, wait::prepare(me, wait::REPLY, ep_id));
            if let Some(t) = thread::get(r) {
                t.reply_to.store(link.0, Ordering::Release);
            }
            if !wait::ready(r) {
                // Получатель снят, пока мы писали: вызов достанется следующему.
                if let Some(t) = thread::get(r) {
                    t.reply_to.store(Link::NONE.0, Ordering::Relaxed);
                }
                wait::abandon(r);
                unblock_self(link);
                continue;
            }
            if local && donate {
                // Быстрый путь: сервер исполняется вместо клиента, на его контексте.
                sched::handoff(me, r, Some(link));
            } else {
                sched::block_current(me);
                sched::wake(r);
            }
            thread::release(r);
            return Ok(Flow::Blocked);
        }
        if let Some(t) = thread::get(r) {
            t.reply_to.store(Link::NONE.0, Ordering::Release);
        }
        wait::finish(r);
        // SAFETY: me — текущий поток этого ЦП-ядра, он в ядре.
        unsafe { thread::frame_mut(me).x[0] = 0 };
        return Ok(Flow::Written);
    }
}

/// Отменить подготовленное ожидание текущего потока (вызов не состоялся).
fn unblock_self(link: Link) {
    if wait::claim_link(link, wait::REPLY) {
        wait::ready(link.tid());
        thread::release(link.tid());
    }
}

/// Ответить клиенту, ждущему ответа `me`. `then_recv` — сразу ждать следующее
/// сообщение (место клиенту возвращается через быстрый путь), иначе `me` продолжает.
fn reply_part(me: u32, msg: &Msg, then_recv: bool) -> Result<(), Error> {
    let t = thread::get(me).ok_or(Error::Internal)?;
    let link = Link(t.reply_to.swap(Link::NONE.0, Ordering::AcqRel));
    if link.is_none() {
        return Err(Error::BadState);
    }
    let client = link.tid();
    let donated = Link(t.donor.load(Ordering::Acquire)) == link;
    // Забрать можно только то самое ожидание: слот клиента мог уйти другому потоку.
    if !wait::claim_link(link, wait::REPLY) {
        // Клиент снят — ответ некому; одолженное место тоже уже не вернуть.
        t.donor.store(Link::NONE.0, Ordering::Release);
        return Ok(());
    }
    if in_exception(client) {
        // Решение обработчика исключения, а не сообщение: регистры потока не трогаются.
        crate::excmsg::on_reply(client, msg);
        return Ok(());
    }
    // SAFETY: клиент забран — его кадр наш.
    unsafe { deliver(client, msg, 0) };
    if !wait::ready(client) {
        wait::abandon(client);
        t.donor.store(Link::NONE.0, Ordering::Release);
        return Ok(());
    }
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
    thread::release(client);
    Ok(())
}

/// Ответить без ожидания следующего сообщения.
pub fn reply(me: u32, msg: Msg) -> Result<Flow, Error> {
    reply_part(me, &msg, false)?;
    // SAFETY: me — текущий поток этого ЦП-ядра, он в ядре.
    unsafe { thread::frame_mut(me).x[0] = 0 };
    Ok(Flow::Written)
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
    let mut q = e.q.lock();
    let mut kind = wait::NONE;
    let sender = q.senders.take_first(|s| {
        for k in [wait::CALL, wait::SEND] {
            if wait::claim(s, k) {
                kind = k;
                return true;
            }
        }
        false
    });
    let Some(s) = sender else {
        wait::prepare(me, wait::RECV, ep_id);
        q.receivers.push_front(me);
        drop(q);
        sched::block_current(me);
        return Ok(Flow::Blocked);
    };
    drop(q);
    let badge = thread::get(s).map_or(0, |t| t.wait_key.load(Ordering::Relaxed));
    // SAFETY: отправитель забран — его кадр и TCB наши.
    let msg = unsafe {
        if in_exception(s) {
            crate::excmsg::stored_msg(s)
        } else {
            Msg::from_thread(s)
        }
    };
    // SAFETY: me — текущий поток этого ЦП-ядра, он в ядре.
    unsafe { deliver(me, &msg, badge) };
    if kind == wait::CALL {
        // Теперь отправитель ждёт ответа `me` — в том же ожидании, с тем же номером.
        if let Some(t) = thread::get(me) {
            t.reply_to
                .store(Link::new(s, wait::seq_of(s)).0, Ordering::Release);
        }
        wait::rewait(s, wait::REPLY);
    } else {
        // SAFETY: отправитель всё ещё наш — результат его `send`.
        unsafe { thread::frame_mut(s).x[0] = 0 };
        wait::finish(s);
    }
    // Если ответ отдал место клиенту, сервер продолжает на своей сущности.
    if !runnable_queued(me) {
        sched::enqueue_local(me);
    }
    Ok(Flow::Written)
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
    if !q.senders.is_empty() {
        return None;
    }
    let r = q.receivers.first()?;
    let rt = thread::get(r)?;
    if rt.home() != Some(here.index()) || !process::is_alive(rt.process.load(Ordering::Relaxed)) {
        return None;
    }
    if !wait::claim_local(r, wait::RECV) {
        return None;
    }
    q.receivers.pop_front();
    drop(q);
    // Получатель наш — дальше без отказов.
    let words = message_words(frame);
    // SAFETY: получатель забран — его кадр наш.
    unsafe { deliver(r, &Msg { info, words }, badge) };
    let link = Link::new(me, wait::prepare(me, wait::REPLY, obj.id));
    rt.reply_to.store(link.0, Ordering::Release);
    wait::ready_local(r);
    Some(sw.switch(r, Some(link)))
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
    if !q.senders.is_empty() || !wait::claim_link_local(link, wait::REPLY) {
        return None;
    }
    // Клиент наш — дальше без отказов. Ответ — из регистров сервера, пока сервер не встал
    // в очередь получателей (тогда его кадр может забрать отправитель с другого ЦП-ядра).
    t.reply_to.store(Link::NONE.0, Ordering::Release);
    let words = message_words(frame);
    // SAFETY: клиент забран — его кадр наш.
    unsafe { deliver(client, &Msg { info, words }, 0) };
    wait::prepare(me, wait::RECV, obj.id);
    q.receivers.push_front(me);
    drop(q);
    wait::ready_local(client);
    Some(sw.switch(client, None))
}

/// Снятие потока: забрать его из ожидания и убрать из очереди объекта. `true` — был в
/// ожидании (и теперь забран вызывающим).
pub fn cancel_wait(id: u32) -> bool {
    let Some(t) = thread::get(id) else {
        return false;
    };
    let Some(kind) = wait::claim_any(id) else {
        return false;
    };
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
        wait::ADDR => crate::waitaddr::remove(on, id),
        wait::CHANNEL => crate::channel::remove(on, id),
        wait::RING => crate::ring::remove(on, id),
        // Сон — без очереди объекта: таймаут снимется, когда поток вернётся в очередь.
        wait::SLEEP => {}
        _ => {}
    }
    true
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
    let link = Link(t.reply_to.swap(Link::NONE.0, Ordering::AcqRel));
    if !wait::claim_link(link, wait::REPLY) {
        return;
    }
    let client = link.tid();
    if in_exception(client) {
        crate::excmsg::abandoned(client);
        return;
    }
    wait::set_result(client, Error::PeerClosed.status(), &[]);
    wait::finish(client);
}
