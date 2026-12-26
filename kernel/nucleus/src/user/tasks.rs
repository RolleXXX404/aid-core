// SPDX-License-Identifier: Apache-2.0
//! Жизненный цикл процессов, потоков, обработчиков исключений и контекстов планирования.
#![forbid(unsafe_code)]

use super::handles::Held;
use super::{
    Cap, CapError, Error, FrameStore, Mapper, OBJECTS, ObjKind, ObjRef, Objects, Ordering, Quota,
    Rights, State, THREAD_RIGHTS, cap, charged, cspace, handle, insert_new, kprintln, lookup, mm,
    process, read_user, schedctx, smp, thread, thread_state,
};

/// `PROCESS_TERMINATE` (ADR 062): код — `i32` в 64 битах со знаком, резерв x2–x3 — нули; цель —
/// `Process` с TERMINATE (уже завершается или мёртв — `BAD_STATE`) или `Pool` с TERMINATE — все
/// процессы его поддерева (x1 ← сколько начали завершаться).
pub(super) fn process_terminate(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    let code = i32::try_from(a[1] as i64).map_err(|_| Error::InvalidArgs)?;
    if a[2] != 0 || a[3] != 0 {
        return Err(Error::InvalidArgs);
    }
    let target = match lookup(pid, a[0], ObjKind::Process, Rights::TERMINATE) {
        Err(Error::WrongType) => return pool_terminate(pid, a[0], code),
        r => r?,
    };
    let victim = target.obj.id;
    let started = process::terminate_begin(victim, i64::from(code)).ok_or(Error::BadState)?;
    crate::trace::trace!(proc::terminate {
        pid: victim,
        by: pid,
        code: code as u64
    });
    kprintln!("процесс {victim}: завершается по capability процессом {pid}, код {code}");
    kprintln!("@aid:proc-terminate pid={victim} by={pid} code={code}");
    process::terminate_end(victim, i64::from(code), started);
    Ok([0; 4])
}

/// `PROCESS_TERMINATE` по пулу (ADR 062): пул помечается навсегда, процессы поддерева завершаются
/// (запущенные — снятием потоков, не запущенные — `EXITING`, разбор с последней ссылкой).
fn pool_terminate(pid: u32, h: u64, code: i32) -> Result<[u64; 4], Error> {
    let pool = lookup(pid, h, ObjKind::Pool, Rights::TERMINATE)?;
    let id = u16::try_from(pool.obj.id).map_err(|_| Error::BadState)?;
    let mut mask = crate::pool::terminate(id)?;
    let mut count = 0u64;
    while mask != 0 {
        let victim = mask.trailing_zeros();
        mask &= mask - 1;
        if process::terminate_in_pool(victim, i64::from(code)) {
            count += 1;
            crate::trace::trace!(proc::terminate {
                pid: victim,
                by: pid,
                code: code as u64
            });
            kprintln!("@aid:proc-terminate pid={victim} by={pid} code={code} pool={id}");
        }
    }
    kprintln!("пул {id}: завершается по capability процессом {pid}, код {code}, процессов {count}");
    Ok([count, 0, 0, 0])
}

/// Новый поток в процессе (по capability на процесс с MANAGE); не запущен.
pub(super) fn thread_create(pid: u32, a: [u64; 4]) -> Result<[u64; 4], Error> {
    let ph = handle(a[0])?;
    let (entry, sp, arg) = (a[1], a[2], a[3]);
    let user_top = 1u64 << mm::state().va_bits;
    if entry % 4 != 0 || entry >= user_top || sp % 16 != 0 || sp == 0 || sp > user_top {
        return Err(Error::InvalidArgs);
    }
    let mut cs = cspace(pid).lock();
    let mut objs = OBJECTS.lock();
    let target = cs
        .lookup(ph, ObjKind::Process, Rights::MANAGE, &mut *objs)
        .map_err(cap::to_abi)?
        .obj
        .id;
    if !process::is_alive(target) {
        return Err(Error::BadState);
    }
    let tid =
        thread::alloc(target, 1, thread::Start { entry, sp, arg }).ok_or(Error::NoResources)?;
    let obj = ObjRef {
        kind: ObjKind::Thread,
        id: tid,
    };
    match insert_new(&mut cs, pid, Cap::new(obj, THREAD_RIGHTS)) {
        Ok(h) => Ok([h.raw(), u64::from(tid), 0, 0]),
        Err(e) => {
            objs.release(obj);
            Err(cap::to_abi(e))
        }
    }
}

pub(super) fn thread_info(pid: u32, h: u64) -> Result<[u64; 4], Error> {
    let cap = lookup(pid, h, ObjKind::Thread, Rights::INSPECT)?;
    let t = thread::get(cap.obj.id).ok_or(Error::Internal)?;
    let state = match t.state() {
        State::New => thread_state::NEW,
        State::Runnable => thread_state::RUNNABLE,
        State::Blocked => thread_state::BLOCKED,
        State::Dead | State::Free => thread_state::DEAD,
    };
    Ok([
        state,
        t.exit_code.load(Ordering::Relaxed) as u64,
        t.cpu_ns.load(Ordering::Relaxed),
        t.home().map_or(u64::MAX, |h| h as u64),
    ])
}

pub(super) fn schedctx_create(pid: u32) -> Result<[u64; 4], Error> {
    let mut cs = cspace(pid).lock();
    let mut objs = OBJECTS.lock();
    let id = charged(pid, Quota::SchedCtx, || {
        schedctx::create().ok_or(Error::NoResources)
    })?;
    let obj = ObjRef {
        kind: ObjKind::SchedCtx,
        id,
    };
    match insert_new(&mut cs, pid, Cap::new(obj, THREAD_RIGHTS)) {
        Ok(h) => Ok([h.raw(), 0, 0, 0]),
        Err(e) => {
            objs.release(obj);
            Err(cap::to_abi(e))
        }
    }
}

/// Параметры контекста: нужен `SchedControl` — процессорным временем распоряжается его
/// держатель.
pub(super) fn schedctx_configure(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    lookup(pid, a[0], ObjKind::SchedControl, Rights::MANAGE)?;
    let sc = lookup(pid, a[1], ObjKind::SchedCtx, Rights::MANAGE)?;
    let cores = smp::table().count.clamp(1, smp::MAX_CORES);
    let p = schedctx::Params::from_abi(a[2], a[3], a[4], a[5], a[6], cores)
        .ok_or(Error::InvalidArgs)?;
    schedctx::configure(sc.obj.id, p);
    Ok([0; 4])
}

pub(super) fn schedctx_bind(pid: u32, sc_h: u64, th: u64) -> Result<[u64; 4], Error> {
    let sc = lookup(pid, sc_h, ObjKind::SchedCtx, Rights::MANAGE)?;
    let th = lookup(pid, th, ObjKind::Thread, Rights::MANAGE)?;
    match schedctx::bind(sc.obj.id, th.obj.id) {
        Ok(()) => Ok([0; 4]),
        Err(schedctx::BindError::Busy) => Err(Error::Busy),
        Err(schedctx::BindError::NoSuchThread) => Err(Error::BadState),
    }
}

/// Обработчик исключений потока или процесса (`ep` = 0 — снять).
pub(super) fn exception_set(pid: u32, target: u64, ep: u64) -> Result<[u64; 4], Error> {
    let th = handle(target)?;
    let cap = {
        let mut cs = cspace(pid).lock();
        let mut objs = OBJECTS.lock();
        let cap = cs.resolve(th, &mut *objs).map_err(cap::to_abi)?;
        objs.retain(cap.obj);
        Held::owned(cap.granted())
    };
    // Сначала тип, затем права — как у всех вызовов (CSpace::lookup).
    let target = match cap.obj.kind {
        ObjKind::Thread => crate::excmsg::Target::Thread(cap.obj.id),
        ObjKind::Process => crate::excmsg::Target::Process(cap.obj.id),
        _ => return Err(cap::to_abi(CapError::WrongType)),
    };
    if !cap.rights.contains(Rights::MANAGE) {
        return Err(cap::to_abi(CapError::AccessDenied));
    }
    let handler = match ep {
        0 => None,
        h => Some(lookup(pid, h, ObjKind::Endpoint, Rights::WRITE)?),
    };
    crate::excmsg::set(target, handler.as_ref().map(|c| (c.obj.id, c.badge)));
    Ok([0; 4])
}

/// Имя для журнала из памяти программы: 1..=16 байт `[A-Za-z0-9_.-]`.
fn name_arg(
    pid: u32,
    ptr: u64,
    len: u64,
    buf: &mut [u8; process::NAME_MAX],
) -> Result<usize, Error> {
    let len = usize::try_from(len)
        .ok()
        .filter(|&l| l > 0 && l <= process::NAME_MAX)
        .ok_or(Error::InvalidArgs)?;
    read_user(pid, ptr, &mut buf[..len])?;
    // Имя печатается в строках журнала как есть (`@aid:proc-create name=…`, `[имя] …`):
    // перевод строки, пробел или `=` подделали бы событие или его поля (N2).
    if !buf[..len]
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(Error::InvalidArgs);
    }
    Ok(len)
}

/// Пустой процесс: адресное пространство без отображений, пустая CSpace, без потоков.
pub(super) fn process_create(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    let pool = lookup(pid, a[0], ObjKind::Pool, Rights::WRITE)?;
    let pool_id = pool.obj.id as u16;
    let mut name = [0u8; process::NAME_MAX];
    let len = name_arg(pid, a[1], a[2], &mut name)?;
    let name = core::str::from_utf8(&name[..len]).map_err(|_| Error::InvalidArgs)?;
    let asid = process::asid_alloc().ok_or(Error::NoResources)?;
    let mm = mm::state();
    let mut s = FrameStore::user(mm.granule, mm.linear_offset, pool_id);
    let Ok(mapper) = Mapper::new(&mut s, mm.granule, mm.va_bits) else {
        process::asid_release(asid);
        return Err(Error::NoMemory);
    };
    let child = match process::create(mapper.root, asid, pool_id) {
        Ok(child) => child,
        Err(e) => {
            process::destroy_tree(mapper.root, pool_id);
            process::asid_release(asid);
            return Err(e);
        }
    };
    process::add_pages(child, s.count as u64);
    process::set_name(child, name);
    let obj = ObjRef {
        kind: ObjKind::Process,
        id: child,
    };
    let mut cs = cspace(pid).lock();
    let mut objs = OBJECTS.lock();
    match insert_new(&mut cs, pid, Cap::new(obj, THREAD_RIGHTS)) {
        Ok(h) => {
            objs.retain(obj);
            kprintln!("@aid:proc-create pid={child} name={name}");
            Ok([h.raw(), 0, 0, 0])
        }
        Err(e) => {
            drop(objs);
            drop(cs);
            process::discard(child);
            Err(cap::to_abi(e))
        }
    }
}
