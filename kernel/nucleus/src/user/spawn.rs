// SPDX-License-Identifier: Apache-2.0
//! Транзакция PROCESS_SPAWN: до запуска потомка все выдаваемые дескрипторы скрыты.
#![forbid(unsafe_code)]

use super::{
    Cap, Error, Handle, Kind, OBJECTS, ObjKind, ObjRef, Objects, Program, Rights, SPAWN_CAPS_MAX,
    STACK_TOP, StartInfo, THREAD_RIGHTS, align_up, cap, copy_in, cspace, kprintln, load, lookup,
    package, process, read_user, sched, schedctx, spawn_fault, thread,
};

/// Новый процесс из программы загрузочного пакета (раздел 8.2): своё адресное
/// пространство и ASID, перемещённые родителем capabilities в стартовом сообщении —
/// и ничего больше. Целиком или никак (19.3): до запуска потомка ничего не публикуется, и
/// любой отказ возвращает родителю всё на прежних номерах.
pub(super) fn process_spawn(pid: u32, a: [u64; 8]) -> Result<[u64; 4], Error> {
    let fault = match a[6] {
        0 => 0,
        _ if !cfg!(debug_assertions) => return Err(Error::NotSupported),
        f @ (spawn_fault::START_INFO | spawn_fault::START) => f,
        _ => return Err(Error::InvalidArgs),
    };
    lookup(pid, a[0], ObjKind::BootPackage, Rights::READ)?;
    // Аргументы (x7, ADR 061) — сразу в стартовое сообщение, роли дескрипторов (ADR 063) — к
    // записям: отказ — до всякой сборки.
    let mut info = StartInfo::default();
    let mut roles = 0u32;
    if a[7] != 0 {
        let mut head = [0u8; 8];
        read_user(pid, a[7], &mut head)?;
        let len = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
        roles = u32::from_le_bytes([head[4], head[5], head[6], head[7]]);
        if len > aid_abi::ARGS_MAX {
            return Err(Error::InvalidArgs);
        }
        let mut args = [0u8; aid_abi::ARGS_MAX];
        read_user(
            pid,
            a[7].checked_add(8).ok_or(Error::OutOfRange)?,
            &mut args[..len],
        )?;
        info.set_args(&args[..len]);
    }
    let len = usize::try_from(a[2])
        .ok()
        .filter(|&l| l > 0 && l <= aid_bootpkg::NAME_BYTES)
        .ok_or(Error::InvalidArgs)?;
    let mut name = [0u8; aid_bootpkg::NAME_BYTES];
    read_user(pid, a[1], &mut name[..len])?;
    let name = core::str::from_utf8(&name[..len]).map_err(|_| Error::InvalidArgs)?;
    let elf = package()
        .and_then(|p| p.find(name))
        .filter(|e| e.kind == Kind::Program)
        .ok_or(Error::NotFound)?;
    let prog = Program::parse(elf.data).map_err(|_| Error::BadState)?;
    // x4: число дескрипторов, выше — маска запечатанных (ADR 061); бит за числом — отказ.
    let n = usize::try_from(a[4] & 0xffff_ffff)
        .ok()
        .filter(|&n| (1..=SPAWN_CAPS_MAX).contains(&n))
        .ok_or(Error::InvalidArgs)?;
    let sealed = a[4] >> aid_abi::seal::SPAWN_SHIFT;
    if sealed >> n != 0 || u64::from(roles) >> (aid_abi::role::BITS as usize * n) != 0 {
        return Err(Error::InvalidArgs);
    }
    let mut raw = [0u8; 4 * SPAWN_CAPS_MAX];
    read_user(pid, a[3], &mut raw[..4 * n])?;
    let mut handles = [Handle::INVALID; SPAWN_CAPS_MAX];
    for (h, b) in handles.iter_mut().zip(raw.as_chunks::<4>().0).take(n) {
        *h = Handle(u32::from_le_bytes(*b));
    }
    let handles = &handles[..n];
    // Первый перемещаемый — пул процесса (ADR 057): держим его, пока процесс не привязан.
    let pool = lookup(pid, u64::from(handles[0].0), ObjKind::Pool, Rights::WRITE)?;
    let pool_id = pool.obj.id as u16;
    let sc = match a[5] {
        0 => None,
        h => Some(lookup(pid, h, ObjKind::SchedCtx, Rights::MANAGE)?),
    };
    // Адресное пространство, процесс и главный поток — пока без capabilities.
    let asid = process::asid_alloc().ok_or(Error::NoResources)?;
    let (mapper, entry, pages) = match load(&prog, pool_id) {
        Ok(v) => v,
        Err(_) => {
            process::asid_release(asid);
            return Err(Error::NoMemory);
        }
    };
    let child = match process::create(mapper.root, asid, pool_id) {
        Ok(child) => child,
        Err(e) => {
            process::destroy_tree(mapper.root, pool_id);
            process::asid_release(asid);
            return Err(e);
        }
    };
    process::add_pages(child, pages);
    process::set_name(child, name);
    let info_va = STACK_TOP - align_up(StartInfo::BYTES as u64, 16);
    let start = thread::Start {
        entry,
        sp: info_va,
        arg: info_va,
    };
    let Some(tid) = thread::alloc(child, 1, start) else {
        process::discard(child);
        return Err(Error::NoResources);
    };
    // Отказ до сборки: последняя ссылка на поток уйдёт вместе с ним (и привязка контекста
    // с ней), а с ней — последняя ссылка на процесс; его разберёт `process::reap` (не здесь:
    // иначе разбор был бы двойным).
    let abort = |e: Error| {
        thread::release(tid);
        Err(e)
    };
    if let Some(sc) = &sc
        && schedctx::bind(sc.obj.id, tid).is_err()
    {
        return abort(Error::Busy);
    }
    let staged = {
        let mut pcs = cspace(pid).lock();
        let mut ccs = cspace(child).lock();
        let mut objs = OBJECTS.lock();
        stage_spawn(
            &mut pcs,
            &mut ccs,
            &mut objs,
            (handles, sealed, roles),
            child,
            tid,
            &mut info,
        )
    };
    let (ph, th) = match staged {
        Ok(v) => v,
        Err(e) => return abort(e),
    };
    // Дальше отказ откатывает собранное: ссылку на поток держит скрытый дескриптор.
    let wrote = fault != spawn_fault::START_INFO
        && copy_in(&process::mapper(child), info_va, &info.to_bytes()).is_ok();
    let started = wrote
        && fault != spawn_fault::START
        && sched::start_with(tid, || {
            kprintln!(
                "процесс {child} ({name}): {} байт ELF, кадров {pages}, передано capabilities {n}, главный поток {tid}",
                elf.data.len()
            );
            #[cfg(debug_assertions)]
            if let Some(us) = crate::bootargs::spawn_pause_us() {
                // Если бы публикация шла после Wake, быстрый потомок
                // мог бы завершиться раньше события о своём запуске.
                crate::sched::metrics::test_pause();
                let until = crate::timer::now_ns().saturating_add(u64::from(us) * 1000);
                while crate::timer::now_ns() < until {
                    core::hint::spin_loop();
                }
                kprintln!("@aid:spawn-hold pid={child} us={us}");
            }
            crate::trace::trace!(proc::spawn {
                pid: child,
                thread: tid
            });
            kprintln!(
                "@aid:proc-spawn pid={child} name={name} caps={n} pages={pages} thread={tid}"
            );
        });
    {
        let mut pcs = cspace(pid).lock();
        let mut objs = OBJECTS.lock();
        if started {
            // Потомок работает: дескрипторы — родителю, перемещённое уходит от него насовсем.
            pcs.unhide(ph);
            pcs.unhide(th);
            for &h in handles {
                pcs.drop_hidden(h, &mut *objs);
            }
        } else {
            // Родителю — всё на прежних номерах; копии в CSpace потомка разберёт
            // `process::reap` вместе с ним (последняя ссылка уходит с дескрипторами).
            for &h in handles {
                pcs.unhide(h);
            }
            pcs.drop_hidden(th, &mut *objs);
            pcs.drop_hidden(ph, &mut *objs);
        }
    }
    if !started {
        if fault == 0 {
            kprintln!("процесс {child}: стартовое сообщение или запуск не удались — откат");
        } else {
            kprintln!("процесс {child}: заказанный отказ {fault} — откат");
        }
        return Err(Error::Internal);
    }
    Ok([ph.raw(), th.raw(), 0, 0])
}

/// Сборка `PROCESS_SPAWN` без публикации (19.3) под блокировками CSpace родителя, CSpace
/// потомка (её ещё никто не видит) и таблицы объектов. Перемещаемые capabilities родитель
/// скрывает (слоты держатся, дескрипторы их не находят), потомок получает копии — каждой
/// своя ссылка; дескрипторы процесса и потока ложатся родителю тоже скрытыми — ссылку на
/// поток переносит его дескриптор. Решает запуск: успех открывает дескрипторы и снимает
/// скрытое, отказ — наоборот. Отказ здесь возвращает всё, кроме ссылки на поток (её
/// отпускает вызывающий) и копий у потомка (их разберут с ним). Бит i `sealed` — копия i-й
/// приходит потомку запечатанной (без TRANSFER, ADR 061); скрытая у родителя — как была.
/// `roles` — роли записей стартового сообщения (`aid_abi::role`, ADR 063).
fn stage_spawn(
    pcs: &mut cap::KCSpace,
    ccs: &mut cap::KCSpace,
    objs: &mut cap::KernelObjects,
    (handles, sealed, roles): (&[Handle], u64, u32),
    child: u32,
    tid: u32,
    info: &mut StartInfo,
) -> Result<(Handle, Handle), Error> {
    for (i, &h) in handles.iter().enumerate() {
        let cap = pcs.resolve(h, objs).map_err(cap::to_abi)?;
        if !cap.rights.contains(Rights::TRANSFER) {
            return Err(Error::AccessDenied);
        }
        if handles[..i].contains(&h) {
            return Err(Error::InvalidArgs);
        }
    }
    // Перемещаемое уходит от родителя только с успехом: места под два дескриптора — свои.
    if pcs.capacity() - pcs.count() < 2 {
        return Err(Error::NoResources);
    }
    let proc_obj = ObjRef {
        kind: ObjKind::Process,
        id: child,
    };
    let th_obj = ObjRef {
        kind: ObjKind::Thread,
        id: tid,
    };
    let mut hidden = 0;
    let mut staged = Ok(());
    for (i, &h) in handles.iter().enumerate() {
        let cap = match pcs.hide(h, Rights::TRANSFER, objs) {
            Ok(cap) => cap,
            Err(e) => {
                staged = Err(cap::to_abi(e));
                break;
            }
        };
        hidden += 1;
        let cap = if sealed >> i & 1 != 0 {
            cap.sealed()
        } else {
            cap
        };
        match ccs.insert(cap) {
            Ok(ch) => {
                objs.retain(cap.obj);
                info.push_role(cap.obj.kind.code(), aid_abi::role::of(roles, i), ch.0);
            }
            Err(e) => {
                staged = Err(cap::to_abi(e));
                break;
            }
        }
    }
    let ph = staged.and_then(|()| {
        pcs.insert_hidden(Cap::new(proc_obj, THREAD_RIGHTS))
            .map_err(cap::to_abi)
    });
    if let Ok(ph) = ph {
        objs.retain(proc_obj);
        match pcs.insert_hidden(Cap::new(th_obj, THREAD_RIGHTS)) {
            Ok(th) => return Ok((ph, th)),
            Err(_) => {
                pcs.drop_hidden(ph, objs);
            }
        }
    }
    for &h in &handles[..hidden] {
        pcs.unhide(h);
    }
    Err(ph.err().unwrap_or(Error::NoResources))
}
