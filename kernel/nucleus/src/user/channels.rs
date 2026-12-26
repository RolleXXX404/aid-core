// SPDX-License-Identifier: Apache-2.0
//! Создание и привязка каналов, атомарная передача сообщения с дескрипторами.
#![forbid(unsafe_code)]

use super::handles::Held;
use super::{
    CHANNEL_RIGHTS, Cap, Error, Handle, OBJECTS, ObjKind, ObjRef, Objects, Quota, Rights, Target,
    cap, charged, cspace, handle, insert_new, lookup, nest, notify, read_user,
};

/// Канал: два конца — две capability у вызывающего.
pub(super) fn channel_create(pid: u32) -> Result<[u64; 4], Error> {
    let e0 = charged(pid, Quota::Channel, || {
        crate::channel::create().map(|(e0, _)| e0 >> 1)
    })? << 1;
    let e1 = e0 | 1;
    let mut cs = cspace(pid).lock();
    let mut objs = OBJECTS.lock();
    let obj = |id| ObjRef {
        kind: ObjKind::Channel,
        id,
    };
    match insert_new(&mut cs, pid, Cap::new(obj(e0), CHANNEL_RIGHTS)) {
        Ok(h0) => match insert_new(&mut cs, pid, Cap::new(obj(e1), CHANNEL_RIGHTS)) {
            Ok(h1) => Ok([h0.raw(), h1.raw(), 0, 0]),
            Err(e) => {
                let _ = cs.close(h0, &mut *objs);
                objs.release(obj(e1));
                Err(cap::to_abi(e))
            }
        },
        Err(e) => {
            objs.release(obj(e0));
            objs.release(obj(e1));
            Err(cap::to_abi(e))
        }
    }
}

/// Записать сообщение: capabilities изымаются из CSpace писателя только после того, как
/// сообщение встало в очередь (всё — под блокировкой CSpace).
pub(super) fn channel_write(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    use aid_abi::channel::{CAPS_MAX, DATA_MAX};
    let len = usize::try_from(a[2])
        .ok()
        .filter(|&l| l <= DATA_MAX)
        .ok_or(Error::InvalidArgs)?;
    let n = usize::try_from(a[4])
        .ok()
        .filter(|&n| n <= CAPS_MAX)
        .ok_or(Error::InvalidArgs)?;
    let mut data = [0u8; DATA_MAX];
    read_user(pid, a[1], &mut data[..len])?;
    let mut raw = [0u8; 4 * CAPS_MAX];
    if n > 0 {
        read_user(pid, a[3], &mut raw[..4 * n])?;
    }
    let mut handles = [Handle::INVALID; CAPS_MAX];
    for (h, b) in handles.iter_mut().zip(raw.as_chunks::<4>().0).take(n) {
        *h = Handle(u32::from_le_bytes(*b));
    }
    let handles = &handles[..n];
    let end_h = handle(a[0])?;
    // Вложение контейнеров проверяется под `nest::LOCK`, а он берётся до CSpace: увидев
    // контейнер среди capabilities без него, проход начинается заново уже с ним.
    let mut nesting = None;
    let (held, pushed) = loop {
        let mut cs = cspace(pid).lock();
        let mut objs = OBJECTS.lock();
        let end_cap = cs
            .lookup(end_h, ObjKind::Channel, Rights::WRITE, &mut *objs)
            .map_err(cap::to_abi)?;
        let end = end_cap.obj;
        let mut caps = [Cap::NULL; CAPS_MAX];
        for (i, &h) in handles.iter().enumerate() {
            let c = cs.resolve(h, &mut *objs).map_err(cap::to_abi)?;
            if !c.rights.contains(Rights::TRANSFER) {
                return Err(Error::AccessDenied);
            }
            // Конец нельзя отправить в собственный канал; дескриптор — не дважды.
            if handles[..i].contains(&h)
                || c.obj.kind == ObjKind::Channel && c.obj.id >> 1 == end.id >> 1
            {
                return Err(Error::InvalidArgs);
            }
            nest::movable(&c)?;
            caps[i] = c;
        }
        let caps = &caps[..n];
        if caps.iter().any(|c| nest::is_container(c.obj.kind)) {
            if nesting.is_none() {
                drop(objs);
                drop(cs);
                nesting = Some(nest::LOCK.lock());
                continue;
            }
            // Сообщение ляжет в очередь другого конца: достижимый из передаваемых, он
            // замкнул бы цикл.
            let into = ObjRef {
                kind: ObjKind::Channel,
                id: end.id ^ 1,
            };
            if nest::reaches(caps, into) {
                return Err(Error::InvalidArgs);
            }
        }
        // Конец удержан до конца вызова: доставка читателю идёт уже без блокировок, и
        // канал не должен уйти из-под неё.
        objs.retain(end);
        let held = Held::owned(end_cap);
        let pushed = crate::channel::push_msg(end.id, &data[..len], caps)?;
        for &h in handles {
            // Проверено выше под той же блокировкой: изъятие не откажет.
            let _ = cs.take(h, &mut *objs);
        }
        break (held, pushed);
    };
    // Доставка ниже сама берёт `nest::LOCK` для сообщения с контейнерами.
    drop(nesting);
    let end = held.obj;
    if let Some(r) = pushed.reader {
        crate::channel::complete_for(end.id ^ 1, r);
    }
    if pushed.pump {
        crate::channel::pump(end.id ^ 1);
    }
    if let Some(t) = pushed.bind {
        t.fire(aid_abi::port::READABLE, len as u64);
    }
    Ok([0; 4])
}

/// Цель «уведомление `n`, биты `bits`» со своей ссылкой и поколением уведомления (ADR 042):
/// событие по устаревшей цели не попадёт в новое уведомление в том же слоте. Вызывающий
/// держит уведомление (`Held`), пока она создаётся.
pub(super) fn notify_target(n: u32, bits: u64) -> Target {
    notify::retain(n);
    Target::Notify {
        id: n,
        bits,
        generation: notify::generation(n),
    }
}

/// Привязать конец канала к уведомлению (привязка держит ссылку на уведомление).
pub(super) fn channel_bind(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    let end = lookup(pid, a[0], ObjKind::Channel, Rights::READ)?;
    let to = match a[1] {
        0 => None,
        h => {
            // Ссылку привязки — пока держим свою (`Held`): иначе закрытие дескриптора другим
            // потоком освободило бы уведомление до `retain`.
            let n = lookup(pid, h, ObjKind::Notification, Rights::SIGNAL)?;
            Some(notify_target(n.obj.id, a[2]))
        }
    };
    bind_channel(end.obj.id, to)
}

/// Конец канала `end` — к цели `to` (её ссылку вызывающий уже взял); уже верные сигналы —
/// новой цели сразу, прежняя привязка отпускается.
pub(super) fn bind_channel(end: u32, to: Option<Target>) -> Result<[u64; 4], Error> {
    let (old, now) = match crate::channel::bind(end, to) {
        Ok(v) => v,
        Err(e) => {
            if let Some(t) = to {
                t.release();
            }
            return Err(e);
        }
    };
    if let Some(t) = old {
        t.release();
    }
    if let Some(t) = to.filter(|_| now != 0) {
        t.fire(now, 0);
    }
    Ok([0; 4])
}
