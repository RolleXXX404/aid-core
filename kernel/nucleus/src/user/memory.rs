// SPDX-License-Identifier: Apache-2.0
//! Квоты пула, проверка прав на регионы, удержание адресного пространства на время вызова.
#![forbid(unsafe_code)]

use super::{
    Error, MEMOBJ_RIGHTS, ObjKind, POOL_RIGHTS, Rights, Undo, accepts_caps, grant_new, lookup,
    process, read_user, sys,
};

/// Объект вида `kind` в квоте пула процесса `pid` (ADR 057): `create` выдаёт номер слота.
/// Разбираемому процессу объект не создаётся (его CSpace capability не примет, AUD-04);
/// проверка без блокировки — ранний отказ, решает вставка (`insert_new`), а она откатывает.
pub(super) fn charged(
    pid: u32,
    kind: crate::pool::Kind,
    create: impl FnOnce() -> Result<u32, Error>,
) -> Result<u32, Error> {
    if !accepts_caps(pid) {
        return Err(Error::BadState);
    }
    crate::pool::charged(crate::pool::of_process(pid), kind, create)
}

/// Объект памяти с пула (`MEMOBJ_CREATE`, ADR 057): весь размер зафиксирован при создании.
pub(super) fn memobj_create(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    let pool = lookup(pid, a[0], ObjKind::Pool, Rights::WRITE)?;
    if a[2] != 0 {
        return Err(Error::InvalidArgs);
    }
    let id = crate::vm::create(pool.obj.id as u16, a[1])?;
    grant_new(pid, ObjKind::MemObj, Some(id), MEMOBJ_RIGHTS)
}

/// Дочерний пул (`POOL_CREATE`): лимит и квоты вырезаются у родителя.
pub(super) fn pool_create(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    use aid_abi::pool::KINDS;
    let parent = lookup(pid, a[0], ObjKind::Pool, Rights::MANAGE)?;
    let n = usize::try_from(a[4])
        .ok()
        .filter(|&n| n <= KINDS)
        .ok_or(Error::InvalidArgs)?;
    let mut raw = [0u8; 4 * KINDS];
    read_user(pid, a[3], &mut raw[..4 * n])?;
    let mut quota = [0u32; KINDS];
    for (q, b) in quota.iter_mut().zip(raw.as_chunks::<4>().0).take(n) {
        *q = u32::from_le_bytes(*b);
    }
    let id = crate::pool::create(parent.obj.id as u16, a[1], a[2], quota)?;
    grant_new(pid, ObjKind::Pool, Some(u32::from(id)), POOL_RIGHTS)
}

/// Сведения о пуле (`POOL_INFO`): деньги или квота вида `x1 − 1`.
pub(super) fn pool_info(pid: u32, h: u64, which: u64) -> Result<[u64; 4], Error> {
    let p = lookup(pid, h, ObjKind::Pool, Rights::INSPECT)?;
    // Разбор объектов без ссылок, идущий на других ЦП-ядрах, — до сведений.
    crate::vm::settle();
    let info = crate::pool::info(p.obj.id)?;
    match which {
        0 => Ok([info.limit, info.used, info.soft, info.peak]),
        k => {
            // Вид — от программы: индекс в таблицы квот (AUD-05).
            let k = crate::arch::index_nospec(k - 1, info.quota.len().min(info.objs.len()))
                .ok_or(Error::InvalidArgs)?;
            Ok([u64::from(info.quota[k]), u64::from(info.objs[k]), 0, 0])
        }
    }
}

/// Отобразить объект памяти в процесс: права отображения не шире capability объекта.
/// Собственное адресное пространство живёт до конца текущего потока.
/// Чужое закрепляется на весь синхронный вызов. Кольцо не имеет потока.
pub(super) fn region_call(
    pid: u32,
    caller: Option<u32>,
    nr: u64,
    a: [u64; 8],
) -> Result<[u64; 4], Error> {
    if nr == sys::ASPACE_MAP {
        return aspace_map(pid, a, false, caller).map(|(v, _)| v);
    }
    let h = lookup(pid, a[0], ObjKind::Process, Rights::MANAGE)?;
    let target = h.obj.id;
    let owner = caller.filter(|_| target == pid);
    pinned(target, || match nr {
        sys::ASPACE_UNMAP => crate::vm::unmap(target, a[1], a[2], owner),
        sys::ASPACE_PROTECT => crate::vm::protect(target, a[1], a[2], a[3], owner),
        _ => Err(Error::InvalidArgs),
    })?;
    if nr == sys::ASPACE_UNMAP && !owner.is_some_and(crate::vm::work::ready) {
        crate::vm::settle();
    }
    Ok([0; 4])
}

/// `undo` — звено цепочки с откатом: только в себя или в процесс, которому ещё не запускали
/// поток (до конца цепочки отображение видит одна программа), с действием для отката.
pub(super) fn aspace_map(
    pid: u32,
    a: [u64; 8],
    undo: bool,
    caller: Option<u32>,
) -> Result<([u64; 4], Option<Undo>), Error> {
    let target = lookup(pid, a[0], ObjKind::Process, Rights::MANAGE)?;
    let mo = lookup(pid, a[1], ObjKind::MemObj, Rights::MAP)?;
    let t = target.obj.id;
    if undo && t != pid && !process::unstarted(t) {
        return Err(Error::InvalidArgs);
    }
    let mut max = 0;
    for (right, prot) in [
        (Rights::READ, aid_abi::vm::PROT_READ),
        (Rights::WRITE, aid_abi::vm::PROT_WRITE),
        (Rights::EXECUTE, aid_abi::vm::PROT_EXEC),
    ] {
        if mo.rights.contains(right) {
            max |= prot;
        }
    }
    let version = pinned(t, || {
        crate::vm::map(
            t,
            mo.obj.id,
            a[2],
            a[3],
            a[4],
            a[5],
            max,
            caller.filter(|_| t == pid),
        )
    })?;
    let undo = undo.then(|| {
        process::retain(t);
        Undo::Mapped {
            pid: t,
            va: a[2],
            len: a[4],
            version,
        }
    });
    Ok(([0; 4], undo))
}

/// Изменить регионы процесса `pid` — с закреплённым адресным пространством. Ссылка на
/// процесс держит его слот, но не жизнь: без закрепления разбор (`vm::Reclaim`,
/// `free_aspace`) шёл бы одновременно, регион, добавленный после снятия регионов, достался
/// бы новому процессу в том же слоте, а страницы ложились бы в освобождаемые таблицы.
/// Процесс уже разбирается — `BAD_STATE`.
pub(super) fn pinned<R>(pid: u32, f: impl FnOnce() -> Result<R, Error>) -> Result<R, Error> {
    if !process::pin_aspace(pid) {
        return Err(Error::BadState);
    }
    let r = f();
    process::unpin_aspace(pid);
    r
}
