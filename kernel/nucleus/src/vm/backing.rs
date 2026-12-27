// SPDX-License-Identifier: Apache-2.0
//! Фиксация, возврат и изменение размера MemObj. Снятие отображений предшествует возврату кадров.
#![forbid(unsafe_code)]

use super::{
    Batch, DYING_BIT, Error, FRAME_BATCH, GONE, Index, MAX_PROCESSES, MAX_REGIONS, MemObj, Nodes,
    Ordering, PageTree, Retired, STEP_BUDGET, abi, arch, check_paid, frame_of, free_retired, granule,
    obj, pages_of, pool, price, process, regions, store, with_index, with_tree,
};

/// Диапазон страниц `[off, off + len)` объекта из `pages` страниц: кратно `vm::ALIGN`, внутри.
/// Размер — под блокировкой индекса (`o.pages`), а не прочитанный до неё.
fn page_range(off: u64, len: u64, pages: u64) -> Result<(u64, u64), Error> {
    let size = pages * granule();
    let aligned = |v: u64| v.is_multiple_of(abi::ALIGN);
    if len == 0 || !aligned(off) || !aligned(len) {
        return Err(Error::InvalidArgs);
    }
    let end = off
        .checked_add(len)
        .filter(|&e| e <= size)
        .ok_or(Error::OutOfRange)?;
    Ok((off / granule(), end / granule()))
}

/// Пометить страницы `[start, end)` к возврату (под блокировкой индекса): оплаченные без кадра
/// — сразу `GONE`, с кадром — `DYING`. Ответ — (возвращено оплаты, страниц с кадрами).
fn mark_gone(o: &MemObj, t: &PageTree, start: u64, end: u64) -> (u64, u64) {
    let (mut paid, mut framed) = (0, 0);
    t.update(&mut Nodes::of(o), start, end, |_, e| {
        if e & (GONE | DYING_BIT) != 0 {
            e
        } else if e == 0 {
            paid += 1;
            GONE
        } else {
            paid += 1;
            framed += 1;
            e | DYING_BIT
        }
    });
    (paid, framed)
}

/// Снять отображения байт `[off, off + len)` объекта `id` во всех процессах: под блокировкой
/// регионов каждого — записи таблиц, сброс TLB (ADR 056) и возврат вынутых таблиц (AUD-02).
///
/// Процессы здесь чужие, и ни ссылки, ни `Ident` на них нет: всё, что касается процесса в
/// порции, — под одной блокировкой его регионов (регион сверяется заново в каждой порции).
/// Пока у него есть регион, слот, корень, ASID и пул — его:
/// разбор снимает регионы под этой же блокировкой раньше `free_aspace`, а пул отвязывается ещё
/// позже. Поэтому таблицы уходят тому пулу, с которого списаны, и списываются с кадров этого
/// процесса до того, как `free_aspace` сверит их (иначе — ложный `leaked_pages`, деньги чужому
/// пулу или никому). Закрепление (`pin_aspace`) здесь не нужно и не годится: у процесса в
/// разборе (закрепление отказало бы) отображение снимать обязательно — закрепившие его раньше
/// ещё копируют в его память, и кадр, оставленный в его таблицах, ушёл бы в пул под ними.
///
/// `pause` — заказанная пауза после каждого задетого процесса (`aid_abi::decommit_fault`,
/// только отладочное ядро): окно, в которое процесс успевает разобраться.
pub(super) fn unmap_everywhere(id: u32, off: u64, len: u64, pause: bool) {
    let end = off + len;
    for pid in 0..MAX_PROCESSES as u32 {
        let Ok(lock) = regions(pid) else {
            continue;
        };
        // Кадры диапазона уже убраны из выдачи. Если под блокировкой
        // региона их нет у процесса, последующие отображения прежних
        // кадров не получат. При повторной записи Paged после очистки
        // отметок будет поставлен новый запрос записи.
        if !lock.lock().iter().any(|r| r.used && r.obj == id) {
            continue;
        }
        let mut hit = false;
        for k in 0..MAX_REGIONS {
            // Порциями по `STEP_BUDGET` шагов (AUD-03): между ними регион могли снять (или
            // поставить на его место новый — номер отображения другой); тогда его страниц из
            // диапазона больше нет — новые отображения возвращаемых страниц не получат.
            let mut resume: Option<(u32, u64)> = None;
            loop {
                let mut retired = Retired::new();
                let rs = lock.lock();
                let r = rs[k];
                if !r.used || r.obj != id || resume.is_some_and(|(v, _)| v != r.version) {
                    break;
                }
                let (lo, hi) = (off.max(r.offset), end.min(r.offset + r.len));
                if lo >= hi {
                    break;
                }
                let (va, size) = (r.start + (lo - r.offset), hi - lo);
                let from = resume.map_or(0, |(_, next)| next);
                let next = match process::mapper(pid).unmap_part(
                    &mut store(pid),
                    va,
                    size,
                    from,
                    STEP_BUDGET,
                    &mut retired,
                ) {
                    Ok((next, _)) => next,
                    // Блоков в регионах нет (ставятся только страницы).
                    Err(_) => {
                        debug_assert!(false, "блок в регионе процесса {pid}");
                        size
                    }
                };
                arch::tlb_flush_asid(process::asid(pid));
                free_retired(pid, &mut retired);
                drop(rs);
                hit = true;
                if next >= size {
                    break;
                }
                resume = Some((r.version, next));
            }
        }
        if cfg!(debug_assertions) && pause && hit {
            crate::sched::metrics::test_pause();
            let until = arch::counter()
                .saturating_add(arch::counter_freq() * aid_abi::decommit_fault::PAUSE_MS / 1000);
            while arch::counter() < until {
                core::hint::spin_loop();
            }
        }
    }
}

/// Вся порция помещается в одну пустую пачку, даже если у каждой
/// страницы есть кадр. Под блокировкой индекса аллокатор не вызывается.
fn portions(start: u64, end: u64) -> impl Iterator<Item = (u64, u64)> {
    (start..end)
        .step_by(FRAME_BATCH)
        .map(move |lo| (lo, lo.saturating_add(FRAME_BATCH as u64).min(end)))
}

/// После общего снятия отображений и TLBI. От повторной фиксации
/// защищает returning либо уже уменьшенный размер объекта.
fn drop_dying(o: &MemObj, start: u64, end: u64) {
    let mut batch = Batch::new(o.pool() == pool::NONE);
    for (lo, hi) in portions(start, end) {
        let guard = o.tree.lock();
        let idx = guard.as_ref().expect("ссылка на возвращаемый объект");
        idx.tree.update(&mut Nodes::of(o), lo, hi, |_, e| {
            if e & DYING_BIT == 0 {
                return e;
            }
            batch.collect(frame_of(e));
            GONE
        });
        if batch.n != 0 {
            o.present.fetch_sub(batch.n as u64, Ordering::Relaxed);
        }
        drop(guard);
        batch.flush();
    }
}

/// Многошаговая операция над объектом (возврат памяти, смена размера) — по одной: вторая —
/// `BUSY`. Флаг снимается и на отказе.
pub(super) fn exclusive<R>(o: &MemObj, f: impl FnOnce() -> Result<R, Error>) -> Result<R, Error> {
    if o.busy
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        return Err(Error::Busy);
    }
    let r = f();
    o.busy.store(false, Ordering::Release);
    r
}

/// Вернуть память `[off, off + len)` объекта (`MEMOBJ_DECOMMIT`): кадры — в пул программ, деньги
/// — пулу объекта, отображения сняты во всех процессах. Закреплённый объект — `BAD_STATE`.
pub fn decommit(id: u32, off: u64, len: u64, pause: bool) -> Result<(), Error> {
    let o = obj(id)?;
    if o.paged.load(Ordering::Relaxed) {
        return Err(Error::BadState);
    }
    exclusive(o, || {
        let (start, end) = {
            let mut guard = o.tree.lock();
            let idx = guard.as_mut().ok_or(Error::BadState)?;
            let (start, end) = page_range(off, len, o.pages.load(Ordering::Relaxed))?;
            if o.pinned.load(Ordering::Relaxed) {
                return Err(Error::BadState);
            }
            // С этой точки отказов нет. Ссылка вызова удерживает объект,
            // exclusive — размер и сам индекс, но не его блокировку.
            debug_assert!(idx.returning.is_empty());
            idx.returning = start..end;
            (start, end)
        };
        let (mut paid, mut framed) = (0, 0);
        for (lo, hi) in portions(start, end) {
            let guard = o.tree.lock();
            let idx = guard.as_ref().expect("ссылка DECOMMIT");
            let (p, f) = mark_gone(o, &idx.tree, lo, hi);
            paid += p;
            framed += f;
            if hi == end {
                o.committed.fetch_sub(paid, Ordering::Relaxed);
                check_paid(o);
            }
        }
        if framed != 0 {
            unmap_everywhere(id, off, len, pause);
            drop_dying(o, start, end);
        }
        pool::refund(o.pool(), paid * granule());
        o.tree.lock().as_mut().expect("ссылка DECOMMIT").returning = 0..0;
        Ok(())
    })
}

/// Снова зафиксировать `[off, off + len)` (`MEMOBJ_COMMIT`): оплатить возвращённые страницы —
/// всё или ничего (`NO_MEMORY` у лимита пула); диапазон с возвращаемыми сейчас страницами —
/// `BUSY` (их ещё снимает чужой `decommit`). Один шаг под блокировкой индекса, и размер —
/// под ней же: хвост, который уменьшение уже пометило (и `pages` уже меньше), — за размером,
/// в оплату он не вернётся (AUD-01). Проверка пересечения предшествует
/// любому списанию, включая случай без кадров и уже снятые страницы.
pub fn commit(id: u32, off: u64, len: u64) -> Result<(), Error> {
    with_index(id, |o, idx| {
        if o.paged.load(Ordering::Relaxed) {
            return Err(Error::BadState);
        }
        let (start, end) = page_range(off, len, o.pages.load(Ordering::Relaxed))?;
        if start < idx.returning.end && idx.returning.start < end {
            return Err(Error::Busy);
        }
        let t = &idx.tree;
        let mut nodes = Nodes::of(o);
        let (mut gone, mut busy) = (0u64, false);
        t.update(&mut nodes, start, end, |_, e| {
            if e == GONE {
                gone += 1;
            } else if e & DYING_BIT != 0 {
                busy = true;
            }
            e
        });
        if busy {
            return Err(Error::Busy);
        }
        if gone == 0 {
            return Ok(());
        }
        pool::charge(o.pool(), gone * granule())?;
        t.update(&mut nodes, start, end, |_, e| if e == GONE { 0 } else { e });
        o.committed.fetch_add(gone, Ordering::Relaxed);
        check_paid(o);
        Ok(())
    })
}

/// Отображён ли хвост объекта `[off, …)` в каком-нибудь процессе.
fn tail_mapped(id: u32, off: u64) -> bool {
    (0..MAX_PROCESSES as u32).any(|pid| {
        regions(pid).is_ok_and(|l| {
            l.lock()
                .iter()
                .any(|r| r.used && r.obj == id && r.offset + r.len > off)
        })
    })
}

/// Сменить размер (`MEMOBJ_RESIZE`): рост — оплата новых страниц и узлов (`NO_MEMORY`),
/// уменьшение — возврат хвоста, как `decommit`; отображённый хвост или закреплённый объект —
/// `BAD_STATE`. Ответ — новый размер, байт.
///
/// Уменьшение: сначала `limit` (новые отображения хвоста — `BUSY`), затем обход регионов
/// (`tail_mapped`), затем под одной блокировкой индекса — проверка закрепления, пометка хвоста,
/// `committed` и `pages` (с этого момента `page_in` хвоста — отказ); отображения хвоста сняты,
/// кадры — в пул, индекс обрезан (в хвосте только `GONE`), деньги — последними. Отказ
/// возвращает `limit` — до первого изменения объекта.
pub fn resize(id: u32, size: u64) -> Result<u64, Error> {
    let pages = pages_of(size)?;
    let o = obj(id)?;
    if o.paged.load(Ordering::Relaxed) {
        return Err(Error::BadState);
    }
    exclusive(o, || resize_exclusive(id, o, pages))
}

fn resize_exclusive(id: u32, o: &MemObj, pages: u64) -> Result<u64, Error> {
    let g = granule();
    let old = o.pages.load(Ordering::Relaxed);
    let cost = |n: u64| price(n).ok_or(Error::OutOfRange);
    if pages > old {
        let delta = cost(pages)? - cost(old)?;
        let mut gl = o.tree.lock();
        let t = &mut gl.as_mut().ok_or(Error::BadState)?.tree;
        pool::charge(o.pool(), delta)?;
        if !t.resize(&mut Nodes::of(o), pages, |_| {}) {
            pool::refund(o.pool(), delta);
            return Err(Error::NoMemory);
        }
        o.committed.fetch_add(pages - old, Ordering::Relaxed);
        o.pages.store(pages, Ordering::Relaxed);
        o.limit.store(pages, Ordering::Relaxed);
        check_paid(o);
        return Ok(pages * g);
    }
    if pages == old {
        return Ok(pages * g);
    }
    let refuse = |e: Error| {
        o.limit.store(old, Ordering::Relaxed);
        Err(e)
    };
    // До обхода регионов: `map`, разминувшийся с обходом, увидит новый предел (оба — под
    // блокировкой регионов того процесса).
    o.limit.store(pages, Ordering::Relaxed);
    if tail_mapped(id, pages * g) {
        return refuse(Error::BadState);
    }
    let marked = with_tree(id, |o, t| {
        if o.pinned.load(Ordering::Relaxed) {
            return Err(Error::BadState);
        }
        let (paid, framed) = mark_gone(o, t, pages, old);
        // Страницы хвоста больше не выдаются (`page_in` сверяет `pages`), оплата хвоста снята.
        o.committed.fetch_sub(paid, Ordering::Relaxed);
        o.pages.store(pages, Ordering::Relaxed);
        check_paid(o);
        Ok((paid, framed))
    });
    let (paid, framed) = match marked {
        Ok(m) => m,
        Err(e) => return refuse(e),
    };
    if framed != 0 {
        unmap_everywhere(id, pages * g, (old - pages) * g, false);
        drop_dying(o, pages, old);
    }
    let mut gl = o.tree.lock();
    if let Some(Index { tree: t, .. }) = gl.as_mut() {
        // В хвосте после `drop_dying` — только `GONE`: кадр туда не ставит ни `page_in` (индекс
        // за размером), ни `commit` (`exclusive`), так что обрезка кадров не теряет.
        t.resize(&mut Nodes::of(o), pages, |e| {
            debug_assert_eq!(e, GONE, "кадр в отрезаемом хвосте объекта памяти");
        });
    }
    drop(gl);
    pool::refund(
        o.pool(),
        paid * g + (cost(old)? - cost(pages)?) - (old - pages) * g,
    );
    Ok(pages * g)
}
