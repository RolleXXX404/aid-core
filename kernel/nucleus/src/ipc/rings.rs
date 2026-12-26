// SPDX-License-Identifier: Apache-2.0
//! Общая очередь потоков и заявок колец, резервирование буфера, доставка и отмена.
#![forbid(unsafe_code)]

use super::{
    Client, EPS, Error, Ident, Link, Msg, NoBuffer, Ordering, Origin, Outcome, Queues, RING_SENDS,
    RingMsg, RingRecv, RingSend, SENDS, Source, abort, commit, deliver, ep, give, in_exception,
    process, release_thread, ring, sched, take_receiver, thread, thread_ident, wait,
};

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
pub(super) fn take_ring_send(q: &mut Queues, ep: u32) -> Option<RingSend> {
    if q.ring_sends == 0 {
        return None;
    }
    let mut sends = SENDS.lock();
    let (i, _) = first_ring_send(&sends, ep)?;
    q.ring_sends -= 1;
    Some(core::mem::replace(&mut sends[i], RingSend::FREE))
}

/// Вынуть получателя-заявку (под блокировкой точки входа).
pub(super) fn take_ring_recv(q: &mut Queues) -> Option<RingRecv> {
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
    } else {
        ring::check_queued(rr.origin, || cancel_req(ep_id, rr.origin));
    }
}

/// Отправитель, вынутый из очереди: поток (забранный; `SEND` или `CALL`) или заявка кольца.
pub(super) enum Sender {
    Thread(wait::Claimed, u32),
    Ring(RingSend),
}

/// Вынуть самого раннего отправителя: потоки и заявки — по номерам постановки (под
/// блокировкой точки входа).
pub(super) fn take_sender(q: &mut Queues, ep: u32) -> Option<Sender> {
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
pub(super) fn sent(o: Origin, call: bool) {
    if call {
        ring::to_reply(o);
    } else {
        ring::deliver(o, 0, 0, [0, 0]);
    }
}

/// Метка, число слов и capabilities сообщения — как старшие биты x8.
#[inline(always)]
pub(super) fn info_word(msg: &Msg) -> u64 {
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
pub(super) fn thread_to_ring(
    ep_id: u32,
    rr: RingRecv,
    me: u32,
    msg: &Msg,
    badge: u64,
    call: bool,
) -> bool {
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
            if msg.extra != 0 {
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
pub(super) fn requeue_thread(ep_id: u32, s: wait::Claimed, kind: u32) {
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
pub(super) fn requeue_ring(ep_id: u32, rs: RingSend) {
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
    ring::check_queued(o, || cancel_req(ep_id, o));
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
pub(super) fn reply_to_ring(from: Ident, o: Origin, msg: &Msg, source: Source<'_>) {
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
