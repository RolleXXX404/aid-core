// SPDX-License-Identifier: Apache-2.0
//! Диспетчеризация операций кольца. Владение журналом отката цепочки LINK/UNDO.
#![forbid(unsafe_code)]

use super::handles::handle_give;
use super::memory::{aspace_map, pinned};
use super::{
    Error, Handle, MsgInfo, OBJECTS, ObjKind, Objects, Rights, call, cap, cspace, handle, ipc,
    lookup, process, read_user, read_user_page, sys,
};

/// Операция кольца (11.4): заявка — тот же вызов с теми же проверками, что системный.
/// Результат — статус и x1, x2 (в CQE больше не помещается; сообщение IPC — в буфер группы).
/// `Op::Wait` — операция встала ждать объект: её завершение положит в кольцо тот, кто её
/// разбудит, — потоков ядра, исполняющих операции, нет. `MULTISHOT` — у `NOTIFY_WAIT`,
/// `CHANNEL_READ` (x1 — группа буферов кольца, x2–x5 — нули) и `IPC_RECV`, с `LINK` нельзя.
/// `UNDO` — звено цепочки с откатом (`call_undo`). `may_wait = false` — звено придержанной
/// цепочки: её исход решается в этой же подаче, ждать нельзя.
pub fn ring_op(
    pid: u32,
    origin: crate::ring::Origin,
    sqe: &aid_abi::ring::Sqe,
    may_wait: bool,
) -> crate::ring::Op {
    use crate::ring::Op;
    use aid_abi::ring::{LINK, MULTISHOT, UNDO};
    let nr = u64::from(sqe.op);
    let link = sqe.flags & LINK != 0;
    let multishot = sqe.flags & MULTISHOT != 0;
    let mut a = [0u64; 8];
    a[..6].copy_from_slice(&sqe.args);
    let done = |r: Result<[u64; 4], Error>| match r {
        Ok(v) => Op::Done(0, [v[0], v[1]]),
        Err(e) => Op::fail(e),
    };
    if sqe.flags & UNDO != 0 {
        // Откат — у звена, за которым цепочка продолжается.
        if !link || multishot {
            return Op::fail(Error::InvalidArgs);
        }
        return match call_undo(pid, nr, a) {
            Ok((v, undo)) => {
                crate::ring::stage_undo(origin, undo);
                Op::Done(0, [v[0], v[1]])
            }
            Err(e) => Op::fail(e),
        };
    }
    if multishot
        && (link
            || !matches!(
                nr,
                sys::NOTIFY_WAIT | sys::CHANNEL_READ | sys::IPC_RECV | sys::PORT_WAIT
            ))
        || !may_wait && waits_in_ring(nr, &a, multishot)
    {
        return Op::fail(Error::InvalidArgs);
    }
    match nr {
        sys::NOTIFY_WAIT => {
            let n = match lookup(pid, a[0], ObjKind::Notification, Rights::WAIT) {
                Ok(c) => c,
                Err(e) => return Op::fail(e),
            };
            match crate::ring::arm_notify(origin, n.obj.id, multishot) {
                Ok(()) => Op::Wait(0),
                Err(e) => Op::fail(e),
            }
        }
        // Срок ожидания пакета (x1) — срок заявки.
        sys::PORT_WAIT => {
            if a[2..6].iter().any(|&x| x != 0) {
                return Op::fail(Error::InvalidArgs);
            }
            let p = match lookup(pid, a[0], ObjKind::Port, Rights::WAIT) {
                Ok(c) => c,
                Err(e) => return Op::fail(e),
            };
            match crate::ring::arm_port(origin, p.obj.id, multishot) {
                Ok(()) => Op::Wait(a[1]),
                Err(e) => Op::fail(e),
            }
        }
        sys::CLOCK_SLEEP => {
            if let Err(e) = lookup(pid, a[0], ObjKind::Clock, Rights::READ) {
                return Op::fail(e);
            }
            if a[2] != 0 {
                return Op::fail(Error::InvalidArgs);
            }
            if a[1] == 0 {
                return Op::Done(0, [0, 0]);
            }
            match crate::ring::arm_sleep(pid, origin, a[1]) {
                Ok(()) => Op::Wait(0),
                Err(e) => Op::fail(e),
            }
        }
        sys::CHANNEL_READ if multishot => {
            if a[2..6].iter().any(|&x| x != 0) {
                return Op::fail(Error::InvalidArgs);
            }
            let end = match lookup(pid, a[0], ObjKind::Channel, Rights::READ) {
                Ok(c) => c,
                Err(e) => return Op::fail(e),
            };
            match crate::ring::arm_channel(origin, end.obj.id, a[1], pid) {
                Ok(()) => Op::Wait(0),
                Err(e) => Op::fail(e),
            }
        }
        // Однократное чтение канала: сообщение — туда же, куда у вызова (буфер и
        // дескрипторы программы), результат с размерами и при ошибке. С `WAIT` на пустой
        // очереди заявка ждёт, и сообщение ей доставит писатель.
        sys::CHANNEL_READ => {
            let end = match lookup(pid, a[0], ObjKind::Channel, Rights::READ) {
                Ok(c) => c,
                Err(e) => return Op::fail(e),
            };
            let args = crate::channel::ReadArgs {
                buf: a[1],
                buf_len: a[2],
                caps: a[3],
                caps_len: a[4],
            };
            if a[5] & aid_abi::channel::WAIT == 0 {
                return match crate::channel::try_read(end.obj.id, pid, args) {
                    Ok((st, v)) => Op::Done(st as i32, v),
                    Err(e) => Op::fail(e),
                };
            }
            match crate::ring::arm_channel_once(origin, end.obj.id, args, pid) {
                Ok(()) => Op::Wait(0),
                Err(e) => Op::fail(e),
            }
        }
        // IPC (11.1) в кольце: сообщение — в памяти программы (`ring::MSG_BYTES`), принятое и
        // ответ — в буфер группы, право ответа на принятый `call` — метка в буфере.
        sys::IPC_SEND | sys::IPC_TRY_SEND | sys::IPC_CALL => {
            let call = nr == sys::IPC_CALL;
            // Группа под ответ — только у `IPC_CALL`; прочие аргументы — нули.
            if a[3..6].iter().any(|&x| x != 0) || !call && a[2] != 0 {
                return Op::fail(Error::InvalidArgs);
            }
            let msg = match ring_msg(pid, a[1]) {
                Ok(m) => m,
                Err(e) => return Op::fail(e),
            };
            let ep = match lookup(pid, a[0], ObjKind::Endpoint, Rights::WRITE) {
                Ok(c) => c,
                Err(e) => return Op::fail(e),
            };
            if nr == sys::IPC_TRY_SEND {
                return done(ipc::ring_try_send(ep.obj.id, ep.badge, pid, &msg).map(|()| [0; 4]));
            }
            let reply = call.then_some(a[2]);
            match crate::ring::arm_send(origin, pid, ep.obj.id, ep.badge, msg, reply) {
                Ok(()) => Op::Wait(0),
                Err(e) => Op::fail(e),
            }
        }
        sys::IPC_RECV => {
            if a[2..6].iter().any(|&x| x != 0) {
                return Op::fail(Error::InvalidArgs);
            }
            let ep = match lookup(pid, a[0], ObjKind::Endpoint, Rights::READ) {
                Ok(c) => c,
                Err(e) => return Op::fail(e),
            };
            match crate::ring::arm_recv(origin, ep.obj.id, a[1], pid, multishot) {
                Ok(()) => Op::Wait(0),
                Err(e) => Op::fail(e),
            }
        }
        // Ответ в кольце называет право ответа явно (x0 — метка из принятого сообщения): у
        // заявки нет своего потока, а принятых без ответа может быть много.
        sys::IPC_REPLY => {
            if a[2..6].iter().any(|&x| x != 0) {
                return Op::fail(Error::InvalidArgs);
            }
            done(ring_msg(pid, a[1]).and_then(|m| ipc::ring_reply(a[0], pid, &m).map(|()| [0; 4])))
        }
        // Ответить (x2 — право, 0 — без ответа; x3 — сообщение) и ждать следующее: x0 —
        // точка входа, x1 — группа. Ответ без клиента — не ошибка, как у вызова.
        sys::IPC_REPLY_RECV => {
            if a[4..6].iter().any(|&x| x != 0) {
                return Op::fail(Error::InvalidArgs);
            }
            let ep = match lookup(pid, a[0], ObjKind::Endpoint, Rights::READ) {
                Ok(c) => c,
                Err(e) => return Op::fail(e),
            };
            if a[2] != 0 {
                match ring_msg(pid, a[3]).and_then(|m| ipc::ring_reply(a[2], pid, &m)) {
                    Ok(()) | Err(Error::BadState) => {}
                    Err(e) => return Op::fail(e),
                }
            }
            match crate::ring::arm_recv(origin, ep.obj.id, a[1], pid, false) {
                Ok(()) => Op::Wait(0),
                Err(e) => Op::fail(e),
            }
        }
        // Ожидание на адресе — та же сверка, что у вызова; таймаут вызова (x2) — срок заявки.
        sys::WAIT_ADDR => {
            let Ok(expected) = u32::try_from(a[1]) else {
                return Op::fail(Error::InvalidArgs);
            };
            match crate::ring::arm_addr(origin, pid, a[0], expected) {
                Ok(()) => Op::Wait(a[2]),
                Err(e) => Op::fail(e),
            }
        }
        // У операции нет своего потока — выходить некому; подача не входит сама в себя и не
        // меняет свои слоты (`RING_REGISTER` — `BUSY` и вызовом) и режим опроса.
        sys::THREAD_EXIT
        | sys::THREAD_UCB
        | sys::RING_ENTER
        | sys::RING_REGISTER
        | sys::RING_POLL => Op::fail(Error::NotSupported),
        _ => done(call(pid, nr, &a)),
    }
}

/// Сообщение IPC операции кольца из памяти программы (`ring::MSG_BYTES`, копия при подаче):
/// слово 0 — метка, число слов и capabilities, как старшие биты x8 у вызова (биты номера
/// вызова — нули), затем слова данных и номера capabilities. Capabilities проверяются сразу
/// (`ipc::check`), забирает их доставка.
fn ring_msg(pid: u32, va: u64) -> Result<ipc::RingMsg, Error> {
    // Метка и слова — одним обходом таблиц: из страницы `va` берётся сразу весь блок, сколько
    // его в ней (лишние байты той же страницы безвредны — она отображена); остаток блока за
    // границей страницы — как прежде, только нужный (AID Labs, H21).
    let mut raw = [0u8; aid_abi::ring::MSG_BYTES as usize];
    let mut got = read_user_page(pid, va, &mut raw)?;
    if got < 8 {
        let at = va.checked_add(got as u64).ok_or(Error::OutOfRange)?;
        read_user(pid, at, &mut raw[got..8])?;
        got = 8;
    }
    let head = u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]);
    let (info, extra) = MsgInfo::decode_extended(head)
        .filter(|_| head & 0xffff == 0)
        .ok_or(Error::InvalidArgs)?;
    let mut words = [0u64; 7];
    let n = usize::from(info.words) + usize::from(info.caps);
    if n > words.len() {
        return Err(Error::InvalidArgs);
    }
    let need = 8 + 8 * n;
    if got < need {
        let at = va.checked_add(got as u64).ok_or(Error::OutOfRange)?;
        read_user(pid, at, &mut raw[got..need])?;
    }
    for (w, b) in words.iter_mut().zip(raw[8..].as_chunks::<8>().0).take(n) {
        *w = u64::from_le_bytes(*b);
    }
    let msg = ipc::Msg { info, words, extra };
    ipc::check(pid, &msg)?;
    ipc::RingMsg::capture(pid, va, msg)
}

/// Операция может встать ждать в кольце (в придержанной цепочке такие нельзя).
fn waits_in_ring(nr: u64, a: &[u64; 8], multishot: bool) -> bool {
    match nr {
        sys::NOTIFY_WAIT
        | sys::PORT_WAIT
        | sys::WAIT_ADDR
        | sys::IPC_SEND
        | sys::IPC_CALL
        | sys::IPC_RECV
        | sys::IPC_REPLY_RECV => true,
        sys::CLOCK_SLEEP => a[1] != 0,
        sys::CHANNEL_READ => multishot || a[5] & aid_abi::channel::WAIT != 0,
        _ => false,
    }
}

/// Действие звена кольца с `UNDO` (11.4, ADR 031): что вернуть при откате цепочки и что
/// довести при её фиксации (`settle`).
#[derive(Clone, Copy, Debug)]
pub enum Undo {
    /// Новые capabilities в CSpace процесса (`*_CREATE`, `HANDLE_DUP`, `HANDLE_MINT`): откат
    /// их закрывает. 0 — второго дескриптора нет.
    Created { pid: u32, handles: [u32; 2] },
    /// `HANDLE_CLOSE`: capability скрыта (`CSpace::hide`) — откат возвращает её на место,
    /// фиксация закрывает.
    Closed { pid: u32, h: u32 },
    /// `ASPACE_MAP` в процесс `pid` (удержан до исхода): откат снимает это отображение.
    Mapped {
        pid: u32,
        va: u64,
        len: u64,
        version: u32,
    },
    /// `HANDLE_GIVE` в не запущенный процесс `to` (удержан до исхода): у отправителя
    /// capability скрыта, у приёмника — копия `copy`. Откат забирает копию и возвращает
    /// скрытую, фиксация освобождает скрытую.
    Given {
        from: u32,
        h: u32,
        to: u32,
        copy: u32,
    },
}

/// Звено с `UNDO`: та же операция, что `call`, и действие для отката. Откатываются только
/// действия, которые до конца цепочки видит одна программа: новые capabilities в её CSpace,
/// закрытие, отображение в себя или в процесс, который она собирает и ещё не запустила,
/// передача в такой процесс. Смену состояния общих объектов (привязки, права, параметры,
/// таймеры, захват устройства) могли увидеть другие — с `UNDO` это `INVALID_ARGS`.
fn call_undo(pid: u32, nr: u64, a: [u64; 8]) -> Result<([u64; 4], Undo), Error> {
    match nr {
        sys::ENDPOINT_CREATE
        | sys::NOTIFY_CREATE
        | sys::MEMOBJ_CREATE
        | sys::MEMOBJ_PAGED
        | sys::CHANNEL_CREATE
        | sys::TIMER_CREATE
        | sys::REVOKER_CREATE
        | sys::PORT_CREATE
        | sys::SCHEDCTX_CREATE
        | sys::RING_CREATE
        | sys::PROCESS_CREATE
        | sys::POOL_CREATE
        | sys::THREAD_CREATE
        | sys::HANDLE_DUP
        | sys::HANDLE_MINT => {
            let v = call(pid, nr, &a)?;
            // Второй дескриптор — только у канала (у потока в x2 — его номер).
            let second = if nr == sys::CHANNEL_CREATE {
                v[1] as u32
            } else {
                0
            };
            Ok((
                v,
                Undo::Created {
                    pid,
                    handles: [v[0] as u32, second],
                },
            ))
        }
        sys::HANDLE_CLOSE => {
            let h = handle(a[0])?;
            cspace(pid)
                .lock()
                .hide(h, Rights::NONE, &mut *OBJECTS.lock())
                .map_err(cap::to_abi)?;
            Ok(([0; 4], Undo::Closed { pid, h: h.0 }))
        }
        sys::HANDLE_GIVE => {
            let (v, undo) = handle_give(pid, a[0], a[1], a[2], true)?;
            Ok((v, undo.ok_or(Error::Internal)?))
        }
        sys::ASPACE_MAP => {
            let (v, undo) = aspace_map(pid, a, true, None)?;
            Ok((v, undo.ok_or(Error::Internal)?))
        }
        _ => Err(Error::InvalidArgs),
    }
}

/// Исход звена с `UNDO`: `commit` — цепочка дошла до конца, иначе — откат. Звать без
/// блокировок (подача кольца между заявками). Шаг, который уже не применить (программа
/// сама закрыла дескриптор или сняла регион, приёмник распорядился копией или разобран),
/// пропускается: чужого ядро не трогает и capability не раздваивает.
pub fn settle(u: Undo, commit: bool) {
    match u {
        Undo::Created { pid, handles } => {
            if !commit {
                let mut cs = cspace(pid).lock();
                let mut objs = OBJECTS.lock();
                for h in handles.into_iter().filter(|&h| h != 0) {
                    let _ = cs.close(Handle(h), &mut *objs);
                }
            }
        }
        Undo::Closed { pid, h } => {
            let mut cs = cspace(pid).lock();
            if commit {
                cs.drop_hidden(Handle(h), &mut *OBJECTS.lock());
            } else {
                cs.unhide(Handle(h));
            }
        }
        Undo::Mapped {
            pid,
            va,
            len,
            version,
        } => {
            if !commit {
                // Процесс уже разбирается — его регионы снимет разбор.
                let _ = pinned(pid, || crate::vm::unmap_exact(pid, va, len, version));
            }
            process::release(pid);
        }
        Undo::Given { from, h, to, copy } => {
            {
                let (first, second) = if from < to { (from, to) } else { (to, from) };
                let mut a = cspace(first).lock();
                let mut b = cspace(second).lock();
                let (src, dst) = if from < to {
                    (&mut *a, &mut *b)
                } else {
                    (&mut *b, &mut *a)
                };
                let mut objs = OBJECTS.lock();
                // Копия у приёмника на месте — забрать её и вернуть скрытую; нет — передача
                // уже состоялась.
                let back = !commit
                    && match dst.remove(Handle(copy)) {
                        Ok(cap) => {
                            objs.release(cap.obj);
                            true
                        }
                        Err(_) => false,
                    };
                if back {
                    src.unhide(Handle(h));
                } else {
                    src.drop_hidden(Handle(h), &mut *objs);
                }
            }
            process::release(to);
        }
    }
}
