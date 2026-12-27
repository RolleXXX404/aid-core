// SPDX-License-Identifier: Apache-2.0
//! Прямой переход между кадрами на одном ЦП. До передачи места возможен отказ.
#![forbid(unsafe_code)]

use super::{
    Handle, Link, Msg, MsgInfo, ObjKind, Ordering, Rights, TrapFrame, deliver, ep, home,
    message_words, process, sched, thread, wait,
};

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
pub fn fast_call(entry: &sched::Entered, frame: &TrapFrame) -> Option<sched::Selected> {
    let info = MsgInfo::decode(frame.x[8]).filter(|i| i.caps == 0)?;
    let h = Handle::from_raw(frame.x[0])?;
    let here = entry.here();
    let sw = sched::begin_direct(entry)?;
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
    let at = crate::arch::trace_tick();
    let link = Link::new(me, wait::prepare_at(me, wait::REPLY, obj.id, at));
    rt.reply_to.store(link.0, Ordering::Release);
    let next = wait::ready_local(rc, at);
    let event = crate::trace::trace!(@point ipc::call { client: me, endpoint: obj.id, fast: 1u8 });
    Some(sw.switch(next, Some(link), at, event))
}

/// Быстрый путь `IPC_REPLY_RECV` — общий случай: клиент ждёт ответа на этом ЦП-ядре и
/// одолжил серверу свой контекст, сообщения на точке входа нет (сервер сразу встаёт
/// ждать), ответ целиком в регистрах. Условия и отказ — как у `fast_call`.
#[inline(always)]
pub fn fast_reply_recv(entry: &sched::Entered, frame: &TrapFrame) -> Option<sched::Selected> {
    let info = MsgInfo::decode(frame.x[8]).filter(|i| i.caps == 0)?;
    let h = Handle::from_raw(frame.x[0])?;
    let here = entry.here();
    let sw = sched::begin_direct(entry)?;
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
    let at = crate::arch::trace_tick();
    wait::prepare_at(me, wait::RECV, obj.id, at);
    q.receivers.push_front(me);
    drop(q);
    let next = wait::ready_local(cc, at);
    let event = crate::trace::trace!(@point ipc::reply { server: me, client, fast: 1u8 });
    Some(sw.switch(next, None, at, event))
}
