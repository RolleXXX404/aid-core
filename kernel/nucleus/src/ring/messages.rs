// SPDX-License-Identifier: Apache-2.0
//! Группы буферов IPC, захват сообщения и одноразовые права ответа.
#![forbid(unsafe_code)]

use super::{
    Buffer, Client, Error, GROUPS, Group, Ident, Inner, NO_GROUP, NoBuffer, Ordering, Origin,
    SUBMITTING, Wait, abi, add, arch, discard, end, get, mm, percore, take_buffer,
};

/// `RING_BUFFERS`: группа `group` из `count` буферов по `size` байт с адреса `base` в
/// памяти процесса `pid` (`count` = 0 — снять группу).
pub fn set_buffers(
    id: u32,
    pid: u32,
    group: u64,
    base: u64,
    size: u64,
    count: u64,
) -> Result<(), Error> {
    let group = arch::index_nospec(group, GROUPS).ok_or(Error::InvalidArgs)?;
    if count > abi::GROUP_SLOTS {
        return Err(Error::InvalidArgs);
    }
    if count > 0 {
        let top = 1u64 << mm::state().va_bits;
        let fits = size
            .checked_mul(count)
            .and_then(|len| base.checked_add(len))
            .is_some_and(|end| end <= top);
        if size < abi::BUF_DATA || !size.is_multiple_of(8) || !base.is_multiple_of(8) || !fits {
            return Err(Error::InvalidArgs);
        }
    }
    let r = get(id).ok_or(Error::BadState)?;
    let mut g = r.inner.lock();
    let grp = &mut g.groups[group];
    // Заведённую группу меняет только её владелец (ADR 042): кольцо бывает общим, а буферы и
    // capabilities сообщений уходят владельцу группы.
    if grp.count != 0 && grp.owner != Ident::of(pid) {
        return Err(Error::AccessDenied);
    }
    if grp.free != grp.all() {
        return Err(Error::Busy);
    }
    *grp = Group {
        owner: Ident::of(pid),
        base,
        size,
        count: count as u32,
        free: 0,
    };
    grp.free = grp.all();
    Ok(())
}

/// `RING_BUF_RETURN`: буферы группы `group` с маской `mask` снова свободны. Только владелец
/// группы (процесс `pid`): иначе ядро писало бы в буферы, которые владелец ещё читает.
pub fn return_buffers(id: u32, pid: u32, group: u64, mask: u64) -> Result<(), Error> {
    let group = arch::index_nospec(group, GROUPS).ok_or(Error::InvalidArgs)?;
    let r = get(id).ok_or(Error::BadState)?;
    let mut g = r.inner.lock();
    let grp = &mut g.groups[group];
    if grp.count == 0 {
        return Err(Error::BadState);
    }
    if grp.owner != Ident::of(pid) {
        return Err(Error::AccessDenied);
    }
    grp.free |= mask & grp.all();
    Ok(())
}

/// Группа `group` кольца годится для сообщений IPC процесса `pid`: есть, в его памяти, буфер
/// вмещает сообщение (`abi::MSG_BUF_BYTES`).
fn msg_group(g: &Inner, group: u64, pid: u32) -> Result<u8, Error> {
    let gi = arch::index_nospec(group, GROUPS)
        .and_then(|gi| u8::try_from(gi).ok())
        .ok_or(Error::InvalidArgs)?;
    let grp = &g.groups[usize::from(gi)];
    if grp.count == 0 || grp.owner != Ident::of(pid) {
        return Err(Error::BadState);
    }
    if grp.size < abi::MSG_BUF_BYTES {
        return Err(Error::BufferTooSmall);
    }
    Ok(gi)
}

/// `IPC_SEND` и `IPC_CALL` из кольца процесса `pid`: заявка — отправитель точки входа `ep`
/// с копией сообщения и бэджем своей capability (capabilities сообщения — в CSpace `pid`).
/// `reply` — ждать ответа (`IPC_CALL`): группа буферов процесса `pid`, буфер под ответ
/// берётся сразу — нет свободного, `NO_RESOURCES`. Завершение `IPC_SEND` — когда сообщение
/// взял получатель; `IPC_CALL` — ответ в буфере.
pub fn arm_send(
    base: Origin,
    pid: u32,
    ep: u32,
    badge: u64,
    msg: crate::ipc::RingMsg,
    reply: Option<u64>,
) -> Result<(), Error> {
    let o = add(base, Wait::Endpoint, ep, NO_GROUP, false)?;
    if let Some(group) = reply
        && let Err(e) = reserve_buffer(o, group, pid)
    {
        discard(o);
        return Err(e);
    }
    let r = crate::ipc::ring_send(ep, badge, o, pid, msg, reply.is_some());
    if r.is_err() {
        discard(o);
    }
    r
}

/// Взять буфер группы `group` под ответ заявке `o` (её номер — только что заведённой).
fn reserve_buffer(o: Origin, group: u64, pid: u32) -> Result<(), Error> {
    let r = get(o.ring).ok_or(Error::BadState)?;
    let mut g = r.inner.lock();
    let gi = msg_group(&g, group, pid)?;
    let i = g.find(o.req).ok_or(Error::BadState)?;
    let grp = &mut g.groups[usize::from(gi)];
    if grp.free == 0 {
        return Err(Error::NoResources);
    }
    let slot = grp.free.trailing_zeros();
    grp.free &= !(1u64 << slot);
    g.pending[i].group = gi;
    g.pending[i].group_owner = Ident::of(pid);
    g.pending[i].buffer = Some(slot);
    Ok(())
}

/// `IPC_RECV` из кольца: заявка — получатель точки входа `ep`; сообщения — в буферы группы
/// `group` процесса `pid` (`MULTISHOT` — поток сообщений). Отправители, уже ждущие в
/// очереди, — сразу.
pub fn arm_recv(base: Origin, ep: u32, group: u64, pid: u32, multishot: bool) -> Result<(), Error> {
    let gi = {
        let r = get(base.ring).ok_or(Error::BadState)?;
        msg_group(&r.inner.lock(), group, pid)?
    };
    let o = add(base, Wait::Endpoint, ep, (gi, Ident::of(pid)), multishot)?;
    let r = crate::ipc::arm_ring_recv(ep, o);
    if r.is_err() {
        discard(o);
    }
    r
}

/// Буфер для сообщения IPC заявке `o`: ответу (`IPC_CALL`) — взятый при подаче, принятому
/// (`IPC_RECV`) — свободный буфер группы. Заявка помечается занятой, как в `take_buffer`.
pub fn msg_buffer(o: Origin) -> Result<Buffer, NoBuffer> {
    let r = get(o.ring).ok_or(NoBuffer::Gone)?;
    let reserved = {
        let mut g = r.inner.lock();
        if r.version.load(Ordering::Acquire) != o.version {
            return Err(NoBuffer::Gone);
        }
        let i = g.find(o.req).ok_or(NoBuffer::Gone)?;
        let p = g.pending[i];
        match p.buffer {
            None => None,
            Some(_) if g.groups[usize::from(p.group)].owner != p.group_owner => {
                return Err(NoBuffer::Fail(Error::BadState));
            }
            Some(slot) => {
                g.pending[i].busy = true;
                let grp = &g.groups[usize::from(p.group)];
                Some(Buffer {
                    slot,
                    va: grp.base + u64::from(slot) * grp.size,
                    size: grp.size,
                    owner: grp.owner,
                })
            }
        }
    };
    match reserved {
        Some(b) => Ok(b),
        None => take_buffer(o),
    }
}

/// Отправитель `IPC_CALL` — заявка `o`: сообщение принято, теперь она ждёт ответа (право
/// ответа — у получателя). Отменённая, пока сообщение доставлялось, кончается `CANCELLED`:
/// ответ, когда придёт, лечь будет некуда.
pub fn to_reply(o: Origin) {
    let Some(r) = get(o.ring) else {
        return;
    };
    let cancelled = {
        let mut g = r.inner.lock();
        if r.version.load(Ordering::Acquire) != o.version {
            return;
        }
        let Some(i) = g.find(o.req) else {
            return;
        };
        g.pending[i].wait = Wait::Reply;
        g.pending[i].on = 0;
        g.pending[i].busy = false;
        g.pending[i].cancelled
    };
    if cancelled {
        end(o, Error::Cancelled);
    }
}

/// Доставка заявке `o` не состоялась, пока ничего не видно программе (отправитель
/// вернулся в очередь): снять пометку. `true` — пока шла доставка, заявку отменили: её
/// последнее завершение `CANCELLED` положено, снять её с объекта — вызывающему.
pub fn unbusy(o: Origin) -> bool {
    let Some(r) = get(o.ring) else {
        return false;
    };
    let cancelled = {
        let mut g = r.inner.lock();
        if r.version.load(Ordering::Acquire) != o.version {
            return false;
        }
        let Some(i) = g.find(o.req) else {
            return false;
        };
        g.pending[i].busy = false;
        g.pending[i].cancelled
    };
    if cancelled {
        end(o, Error::Cancelled);
    }
    cancelled
}

/// Право ответа клиенту `client` в кольце заявки-получателя `o`; в ответе — его метка
/// (`IPC_REPLY` в кольце). Мест нет — `NO_RESOURCES`, кольца нет — `BAD_STATE`.
pub fn grant_reply(o: Origin, client: Client) -> Result<u64, Error> {
    let r = get(o.ring).ok_or(Error::BadState)?;
    let mut g = r.inner.lock();
    if r.version.load(Ordering::Acquire) != o.version {
        return Err(Error::BadState);
    }
    let i = g
        .replies
        .iter()
        .position(|rp| rp.client.is_none())
        .ok_or(Error::NoResources)?;
    let rp = &mut g.replies[i];
    rp.version = rp.version.wrapping_add(1);
    rp.client = Some(client);
    Ok((u64::from(rp.version) << 32) | (i as u64 + 1))
}

/// Запись права по метке `token` у кольца.
fn reply_slot(g: &Inner, token: u64) -> Option<usize> {
    let i = usize::try_from((token as u32).checked_sub(1)?).ok()?;
    g.replies
        .get(i)
        .filter(|rp| rp.client.is_some() && rp.version == (token >> 32) as u32)
        .map(|_| i)
}

/// Вернуть выданное право (сообщение так и не доставлено): клиент ждёт дальше.
pub fn revoke_reply(o: Origin, token: u64) {
    if let Some(r) = get(o.ring) {
        let mut g = r.inner.lock();
        if r.version.load(Ordering::Acquire) == o.version
            && let Some(i) = reply_slot(&g, token)
        {
            g.replies[i].client = None;
        }
    }
}

/// Забрать право ответа по метке `token` у кольца, чью подачу ведёт это ЦП-ядро (`IPC_REPLY`
/// в кольце). Вне подачи, чужая или устаревшая метка — `BAD_STATE`, как ответ без клиента у
/// вызова.
pub fn take_reply(token: u64) -> Result<Client, Error> {
    let id = percore::current_index()
        .and_then(|c| SUBMITTING[c].load(Ordering::Relaxed).checked_sub(1))
        .ok_or(Error::BadState)?;
    let r = get(id).ok_or(Error::BadState)?;
    let mut g = r.inner.lock();
    let i = reply_slot(&g, token).ok_or(Error::BadState)?;
    g.replies[i].client.take().ok_or(Error::BadState)
}
