// SPDX-License-Identifier: Apache-2.0
//! Владение ссылкой во время вызова, проверка прав, отзыв и перенос между CSpace.
#![forbid(unsafe_code)]

use super::{
    Cap, CapError, Error, Granted, Handle, OBJECTS, ObjKind, ObjRef, Objects, REVOKER_RIGHTS,
    Rights, Undo, cap, nest, process, write_user,
};

/// Процесс `pid` ещё принимает capabilities (не разбирается).
pub(super) fn accepts_caps(pid: u32) -> bool {
    process::get(pid).is_some_and(process::Process::accepts_caps)
}

/// Положить новую capability в CSpace процесса `pid` (под её блокировкой). Разбираемому
/// процессу — отказ (`accepts_caps`); очищенная разбором CSpace отказала бы и сама
/// (`CapError::Closed`): иначе проход опроса кольца клал бы capabilities, которые унаследует
/// следующий процесс в слоте (AUD-04). На отказе объект отпускает вызывающий — откат: квота и
/// деньги возвращаются пулу.
pub(super) fn insert_new(
    cs: &mut crate::cap::KCSpace,
    pid: u32,
    cap: Cap,
) -> Result<Handle, CapError> {
    if !accepts_caps(pid) {
        return Err(CapError::Closed);
    }
    cs.insert(cap)
}

/// Новый объект ядра с capability на него у процесса `pid`.
pub(super) fn grant_new(
    pid: u32,
    kind: ObjKind,
    id: Option<u32>,
    rights: Rights,
) -> Result<[u64; 4], Error> {
    let id = id.ok_or(Error::NoResources)?;
    let obj = ObjRef { kind, id };
    let mut cs = cspace(pid).lock();
    let mut objs = OBJECTS.lock();
    match insert_new(&mut cs, pid, Cap::new(obj, rights)) {
        Ok(h) => Ok([h.raw(), 0, 0, 0]),
        Err(e) => {
            objs.release(obj);
            Err(cap::to_abi(e))
        }
    }
}

/// Дескриптор из регистра: старшие 32 бита — нули. В операции кольца на его месте может
/// стоять результат звена цепочки (`ring::RESULT`).
pub(super) fn handle(v: u64) -> Result<Handle, Error> {
    let v = if v & aid_abi::ring::RESULT != 0 {
        crate::ring::result(v)?
    } else {
        v
    };
    Handle::from_raw(v).ok_or_else(|| cap::to_abi(CapError::InvalidHandle))
}

pub(super) fn cspace(pid: u32) -> &'static crate::lock::SpinLock<crate::cap::KCSpace> {
    match process::get(pid) {
        Some(p) => &p.cspace,
        None => panic!("нет процесса {pid}"),
    }
}

/// Capability с удержанным объектом: ссылка взята под блокировкой CSpace, пока
/// capability ещё держала объект, и отпускается вместе со значением. Пока оно живо,
/// закрытие дескриптора другим потоком не уничтожит объект и не отдаст его слот новому
/// — вызов не подействует на чужой объект. Копию из слота кольца (`ring::fixed`) держит
/// сам слот на время подачи — тогда своей ссылки нет.
pub(super) struct Held {
    granted: Granted,
    owned: bool,
}

impl Held {
    pub(super) fn owned(granted: Granted) -> Held {
        Held {
            granted,
            owned: true,
        }
    }

    fn borrowed(granted: Granted) -> Held {
        Held {
            granted,
            owned: false,
        }
    }
}

impl core::ops::Deref for Held {
    type Target = Granted;

    fn deref(&self) -> &Granted {
        &self.granted
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        if self.owned {
            cap::release_held(self.granted.obj);
        }
    }
}

/// Проверка capability для вызова: тип, права, отзыв. Объект удержан, пока жив ответ, —
/// держать его до конца операции.
///
/// Глобальную таблицу объектов (`OBJECTS`) берёт только capability с цепочкой отзыва или на
/// отзыватель: эпохи и счётчики отзывателей живут в ней. Остальным хватает своей CSpace —
/// поколение слота она проверила, а объект удерживает собственный атомарный счётчик
/// (AID Labs, гипотеза H7).
pub(super) fn lookup(pid: u32, h: u64, kind: ObjKind, need: Rights) -> Result<Held, Error> {
    // Зарегистрированный дескриптор и результат звена — только в операции кольца (вне
    // подачи — неверный); обычный дескриптор проверяется одним сравнением.
    let h = if h >> 32 != 0 {
        if h & aid_abi::ring::FIXED != 0 {
            return crate::ring::fixed(pid, h & !aid_abi::ring::FIXED, kind, need)
                .map(Held::borrowed);
        }
        handle(h)?
    } else {
        Handle(h as u32)
    };
    let mut cs = cspace(pid).lock();
    if kind != ObjKind::Revoker
        && let Some(granted) = cs.lookup_simple(h, kind, need).map_err(cap::to_abi)?
    {
        // Вечный объект (часы, журнал, …) ссылок не считает — удерживать нечего.
        if !cap::counted(kind) {
            return Ok(Held::borrowed(granted));
        }
        cap::retain_object(granted.obj);
        return Ok(Held::owned(granted));
    }
    let mut objs = OBJECTS.lock();
    let granted = cs.lookup(h, kind, need, &mut *objs).map_err(cap::to_abi)?;
    objs.retain(granted.obj);
    Ok(Held::owned(granted))
}

pub(super) fn handle_close(pid: u32, h: u64) -> Result<[u64; 4], Error> {
    let h = handle(h)?;
    cspace(pid)
        .lock()
        .close(h, &mut *OBJECTS.lock())
        .map_err(cap::to_abi)?;
    // Последняя ссылка на объект памяти: деньги пулу — к концу этого вызова (ADR 057).
    crate::vm::settle();
    Ok([0; 4])
}

pub(super) fn handle_mint(
    pid: u32,
    h: u64,
    mask: u64,
    badge: u64,
    revoker: u64,
) -> Result<[u64; 4], Error> {
    let h = handle(h)?;
    let mask = u32::try_from(mask).map_err(|_| cap::to_abi(CapError::InvalidRights))?;
    let revoker = match revoker {
        0 => None,
        v => Some(handle(v)?),
    };
    let mut cs = cspace(pid).lock();
    let new = cs
        .mint(h, mask, badge, revoker, &mut *OBJECTS.lock())
        .map_err(cap::to_abi)?;
    Ok([new.raw(), 0, 0, 0])
}

/// `HANDLE_LIST` (ADR 061): свои действующие capabilities записями `handle_list::RECORD` байт —
/// кусками по 16 под блокировками CSpace и таблицы объектов, `write_user` — без них.
pub(super) fn handle_list(pid: u32, ptr: u64, len: u64, cursor: u64) -> Result<[u64; 4], Error> {
    use aid_abi::handle_list::RECORD;
    const CHUNK: usize = 16;
    let slots = crate::cap::CSPACE_SLOTS;
    if len == 0 {
        return Ok([cspace(pid).lock().count() as u64, 0, 0, 0]);
    }
    let room = usize::try_from(len / RECORD as u64).unwrap_or(usize::MAX);
    if room == 0 {
        return Err(Error::BufferTooSmall);
    }
    let mut index = usize::try_from(cursor)
        .map_err(|_| Error::InvalidArgs)?
        .max(1);
    let mut written = 0usize;
    while index < slots && written < room {
        let mut recs = [0u8; RECORD * CHUNK];
        let mut n = 0;
        {
            let mut cs = cspace(pid).lock();
            let mut objs = OBJECTS.lock();
            while n < CHUNK && written + n < room && index < slots {
                if let Some(h) = cs.handle_at(index)
                    && let Ok((kind, rights)) = cs.inspect(h, &mut *objs)
                {
                    let r = &mut recs[n * RECORD..(n + 1) * RECORD];
                    r[0..4].copy_from_slice(&h.0.to_le_bytes());
                    r[4..6].copy_from_slice(&kind.code().to_le_bytes());
                    r[8..12].copy_from_slice(&rights.bits().to_le_bytes());
                    n += 1;
                }
                index += 1;
            }
        }
        let at = ptr
            .checked_add((written * RECORD) as u64)
            .ok_or(Error::OutOfRange)?;
        write_user(pid, at, &recs[..n * RECORD])?;
        written += n;
    }
    let next = if index >= slots { 0 } else { index as u64 };
    Ok([written as u64, next, 0, 0])
}

pub(super) fn handle_inspect(pid: u32, h: u64, query: u64) -> Result<[u64; 4], Error> {
    let h = handle(h)?;
    let mut cs = cspace(pid).lock();
    let c = cs.resolve(h, &mut *OBJECTS.lock()).map_err(cap::to_abi)?;
    let own = query == aid_abi::inspect::SELF && c.obj.kind == ObjKind::Process && c.obj.id == pid;
    Ok([
        u64::from(c.obj.kind.code()),
        u64::from(c.rights.bits()),
        u64::from(own),
        0,
    ])
}

pub(super) fn revoker_create(pid: u32) -> Result<[u64; 4], Error> {
    let mut cs = cspace(pid).lock();
    let mut objs = OBJECTS.lock();
    let id = objs
        .create_revoker(crate::pool::of_process(pid))
        .ok_or(Error::NoResources)?;
    let obj = ObjRef {
        kind: ObjKind::Revoker,
        id,
    };
    match insert_new(&mut cs, pid, Cap::new(obj, REVOKER_RIGHTS)) {
        Ok(h) => Ok([h.raw(), 0, 0, 0]),
        Err(e) => {
            objs.release(obj);
            Err(cap::to_abi(e))
        }
    }
}

pub(super) fn revoke(pid: u32, h: u64) -> Result<[u64; 4], Error> {
    let h = handle(h)?;
    let mut cs = cspace(pid).lock();
    let mut objs = OBJECTS.lock();
    let rv = cs
        .lookup(h, ObjKind::Revoker, Rights::MANAGE, &mut *objs)
        .map_err(cap::to_abi)?;
    if !objs.revoke(rv.obj.id) {
        return Err(Error::Internal);
    }
    Ok([0; 4])
}

/// Переместить capability в CSpace процесса (обе CSpace — в порядке номеров процессов,
/// чтобы встречные передачи не заперли друг друга). `undo` — звено цепочки с откатом: только
/// в процесс, которому ещё не запускали поток; у отправителя capability не уходит, а
/// скрывается до исхода цепочки (`Undo::Given`).
pub(super) fn handle_give(
    pid: u32,
    target_h: u64,
    h: u64,
    flags: u64,
    undo: bool,
) -> Result<([u64; 4], Option<Undo>), Error> {
    // x2: 0 или печать (ADR 061) — копия приходит без TRANSFER.
    let seal = match flags {
        0 => false,
        aid_abi::seal::GIVE => true,
        _ => return Err(Error::InvalidArgs),
    };
    let target_cap = lookup(pid, target_h, ObjKind::Process, Rights::MANAGE)?;
    let target = target_cap.obj.id;
    let h = handle(h)?;
    if target == pid {
        return Err(Error::InvalidArgs);
    }
    let (first, second) = if pid < target {
        (pid, target)
    } else {
        (target, pid)
    };
    let mut a = cspace(first).lock();
    let mut b = cspace(second).lock();
    let (from, to) = if pid < target {
        (&mut *a, &mut *b)
    } else {
        (&mut *b, &mut *a)
    };
    // Под блокировкой CSpace приёмника: разобранному процессу capability не отдаётся.
    if !process::get(target).is_some_and(process::Process::accepts_caps) {
        return Err(Error::BadState);
    }
    // CSpace ещё не запущенного приёмника — контейнер (`nest`).
    let unstarted = process::unstarted(target);
    if undo && !unstarted {
        return Err(Error::InvalidArgs);
    }
    if unstarted {
        nest::movable(&from.get(h).map_err(cap::to_abi)?)?;
    }
    let mut objs = OBJECTS.lock();
    if !undo {
        let new = aid_cap::transfer(from, h, to, &mut *objs, seal).map_err(cap::to_abi)?;
        return Ok(([new.raw(), 0, 0, 0], None));
    }
    let cap = from
        .hide(h, Rights::TRANSFER, &mut *objs)
        .map_err(cap::to_abi)?;
    match to.insert(if seal { cap.sealed() } else { cap }) {
        Ok(copy) => {
            // У копии своя ссылка на объект; скрытая держит свою до исхода цепочки.
            objs.retain(cap.obj);
            process::retain(target);
            Ok((
                [copy.raw(), 0, 0, 0],
                Some(Undo::Given {
                    from: pid,
                    h: h.0,
                    to: target,
                    copy: copy.0,
                }),
            ))
        }
        Err(e) => {
            from.unhide(h);
            Err(cap::to_abi(e))
        }
    }
}
