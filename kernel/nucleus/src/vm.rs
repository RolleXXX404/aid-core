//! Объекты памяти и регионы адресных пространств (разделы 7.3, 7.4, веха M2.6; ADR 057).
//!
//! MemObj (анонимный) — нулевая память, списанная с пула при фиксации: создание фиксирует весь
//! размер (страницы и узлы индекса — деньги пула сразу), кадр страницы появляется при первом
//! обращении (отказ страницы) или сразу (`POPULATE`) уже оплаченным (`frames::alloc_paid`) —
//! без overcommit. Индекс страниц — полное радикс-дерево кадров (`aid_mm::PageTree`): размер
//! объекта ограничен деньгами пула, а не одним кадром адресов. Запись листа: 0 — оплачено, кадра
//! нет; адрес кадра; `GONE` — не оплачено (`MEMOBJ_DECOMMIT`); адрес | `DYING` — кадр снимается.
//! Объект можно отобразить в несколько процессов — общая память.
//!
//! Возврат памяти (`decommit`, уменьшение): записи помечаются под блокировкой объекта (оплаченное
//! без кадра — сразу `GONE`, кадр — `DYING`: отказ страницы и копия ядра его уже не берут), затем
//! отображения диапазона снимаются во всех процессах (блокировка регионов каждого, сброс TLB под
//! ней, ADR 056), и только после этого кадры уходят в пул программ, а деньги — пулу объекта.
//! Объект, чьи страницы отданы ядру или устройству (`pinned`: кольцо, DMA, буфер трассировки),
//! память не возвращает.
//!
//! Последняя ссылка не разбирает объект на месте (её отпускают и под блокировками CSpace и
//! таблицы объектов): объект — `DYING`, кадры, деньги и квоту вернёт отложенная работа (`reap`).
//!
//! Регион процесса — `[start, len) → (MemObj, offset)` с правами; W и X вместе запрещены,
//! права не шире данных capability объекта. Кадры принадлежат объекту, а не процессу:
//! снятие региона стирает записи таблиц, кадры живут, пока жив объект. Таблицы страниц
//! процесса — кадры его пула (`FrameStore::user`), списанные при выделении.
//!
//! Снятие региона вынимает опустевшие таблицы страниц (`Mapper::unmap`, ADR 056): запись
//! родителя обнуляется под блокировкой регионов, там же — сброс TLB по ASID (`TLBI ASIDE1IS`
//! снимает и промежуточные записи, `DSB ISH` ждёт его на всех ЦП-ядрах), и только после него
//! кадры таблиц возвращаются в пул и списываются с кадров процесса (`free_retired`).
//!
//! Порядок блокировок: регионы процесса → объект памяти → кадры.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use aid_abi::{Error, vm as abi};
use aid_mm::physmap::align_down;
use aid_mm::{Attrs, MapError, Mapper, NodeStore, PageTree, Retired};

use crate::lock::SpinLock;
use crate::mm::{self, FrameStore};
use crate::pool::{self, Kind};
use crate::process::{self, MAX_PROCESSES};
use crate::{arch, frames};

/// Слотов объектов памяти; каждый объект программы — в квоте своего пула (`pool::Kind::MemObj`),
/// так что один процесс не займёт всех.
pub const MAX_MEMOBJS: usize = 256;
/// Регионов на процесс.
pub const MAX_REGIONS: usize = 32;

const FREE: u32 = 0;
const LIVE: u32 = 1;
/// Последняя ссылка ушла: кадры, деньги и квоту вернёт `reap`.
const DYING: u32 = 2;
/// Слот занят, поля ещё не заполнены.
const INIT: u32 = 3;

/// Запись листа: страница не оплачена (возвращена).
const GONE: u64 = 1;
/// Бит записи листа: кадр снимается (отображения снимаются, кадр уйдёт в пул).
const DYING_BIT: u64 = 2;

pub struct MemObj {
    state: AtomicU32,
    refs: AtomicU32,
    /// Пул, с которого списан объект (`pool::NONE` — объект ядра: кадры из запаса ядра).
    pool: AtomicU32,
    /// Страниц (гранул) в объекте.
    pages: AtomicU64,
    /// Кадров страниц сейчас.
    present: AtomicU64,
    /// Оплаченных страниц (кроме `GONE`).
    committed: AtomicU64,
    /// Страницы отданы ядру или устройству: память не возвращается.
    pinned: AtomicBool,
    /// Идёт возврат памяти или смена размера (несколько шагов с отпусканием блокировки):
    /// второй такой вызов — `BUSY`.
    busy: AtomicBool,
    /// Закреплён ядром навсегда (`wire`): не объект программ — сверка `live` его не считает.
    wired: AtomicU32,
    /// Индекс страниц; выделение страниц — под ней же: две нити не выделят одну страницу дважды.
    tree: SpinLock<Option<PageTree>>,
}

impl MemObj {
    const fn new() -> MemObj {
        MemObj {
            state: AtomicU32::new(FREE),
            refs: AtomicU32::new(0),
            pool: AtomicU32::new(0),
            pages: AtomicU64::new(0),
            present: AtomicU64::new(0),
            committed: AtomicU64::new(0),
            pinned: AtomicBool::new(false),
            busy: AtomicBool::new(false),
            wired: AtomicU32::new(0),
            tree: SpinLock::ranked(crate::lock::rank::MEMOBJ, None),
        }
    }

    fn pool(&self) -> u16 {
        self.pool.load(Ordering::Relaxed) as u16
    }
}

static OBJS: [MemObj; MAX_MEMOBJS] = [const { MemObj::new() }; MAX_MEMOBJS];

/// Объекты, ждущие разбора (`reap`): бит — слот.
static DYING_SET: [AtomicU64; MAX_MEMOBJS / 64] = [const { AtomicU64::new(0) }; MAX_MEMOBJS / 64];
/// Разборов, идущих сейчас: разбор забирает биты до работы, поэтому «битов нет» ещё не значит
/// «разобрано» — ждущий итога сверяет и этот счёт (`settle`). SeqCst — в одном порядке с битами.
static REAPERS: AtomicUsize = AtomicUsize::new(0);

fn granule() -> u64 {
    mm::state().granule.size()
}

fn shift() -> u32 {
    mm::state().granule.shift() - 3
}

/// Страница объекта памяти (гранула ядра), байт.
pub fn page_size() -> u64 {
    granule()
}

fn obj(id: u32) -> Result<&'static MemObj, Error> {
    OBJS.get(id as usize)
        .filter(|o| o.state.load(Ordering::Acquire) == LIVE)
        .ok_or(Error::BadState)
}

/// Узлы индекса и страницы — в линейном отображении: у объекта программ — оплаченные кадры
/// пула программ, у объекта ядра — кадры его запаса.
struct Nodes {
    kernel: bool,
}

impl Nodes {
    fn of(o: &MemObj) -> Nodes {
        Nodes {
            kernel: o.pool() == pool::NONE,
        }
    }

    fn cell(node: u64, index: usize) -> *mut u64 {
        (mm::phys_to_virt(node as usize) + index * 8) as *mut u64
    }

    /// Обнулённый кадр (узел или страница).
    fn frame(&self) -> Option<u64> {
        let pa = if self.kernel {
            frames::alloc(0, frames::KERNEL).ok()?
        } else {
            frames::alloc_paid().ok()?
        };
        frames::zero(pa);
        Some(pa)
    }

    fn release(&self, pa: u64) {
        let _ = if self.kernel {
            frames::free(pa, 0, frames::KERNEL)
        } else {
            frames::free_paid(pa)
        };
    }
}

impl NodeStore for Nodes {
    fn alloc_node(&mut self) -> Option<u64> {
        self.frame()
    }

    fn free_node(&mut self, node: u64) {
        self.release(node);
    }

    fn read(&self, node: u64, index: usize) -> u64 {
        // SAFETY: узел — кадр индекса живого объекта (выдан `alloc_node`, не освобождён), в
        // линейном отображении; индекс меньше записей узла (`PageTree`).
        unsafe { Nodes::cell(node, index).read_volatile() }
    }

    fn write(&mut self, node: u64, index: usize, value: u64) {
        // SAFETY: как в `read`; пишут только под блокировкой индекса объекта.
        unsafe { Nodes::cell(node, index).write_volatile(value) }
    }
}

/// Кадр в записи листа (без битов).
const fn frame_of(e: u64) -> u64 {
    e & !(GONE | DYING_BIT)
}

/// Деньги объекта на `pages` страниц: страницы и узлы индекса, байт.
fn price(pages: u64) -> Option<u64> {
    let nodes = PageTree::nodes_for(pages, shift())?;
    pages.checked_add(nodes)?.checked_mul(granule())
}

/// Страниц в `size` байтах (кратно `vm::ALIGN`, не 0).
fn pages_of(size: u64) -> Result<u64, Error> {
    if size == 0 {
        return Err(Error::InvalidArgs);
    }
    let size = size
        .checked_next_multiple_of(abi::ALIGN)
        .ok_or(Error::OutOfRange)?;
    if size > abi::MAP_END - abi::MAP_BASE {
        return Err(Error::OutOfRange);
    }
    Ok(size / granule())
}

/// Новый анонимный объект размером `size` (до `vm::ALIGN`) с одной ссылкой; весь размер
/// зафиксирован — списан с пула `owner` вместе с узлами индекса (`pool::NONE` — объект ядра).
/// Отказ — до первого изменения: денег нет — `NO_MEMORY`, квоты — `NO_RESOURCES`.
pub fn create(owner: u16, size: u64) -> Result<u32, Error> {
    let pages = pages_of(size)?;
    let bytes = price(pages).ok_or(Error::OutOfRange)?;
    pool::take_paid(owner, Kind::MemObj, bytes)?;
    let found = OBJS.iter().enumerate().find(|(_, o)| {
        o.state
            .compare_exchange(FREE, INIT, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    });
    let Some((id, o)) = found else {
        // По построению не бывает: сумма квот не больше слотов.
        pool::untake_paid(owner, Kind::MemObj, bytes);
        return Err(Error::NoResources);
    };
    o.pool.store(u32::from(owner), Ordering::Relaxed);
    let Some(tree) = PageTree::new(&mut Nodes::of(o), pages, shift()) else {
        o.state.store(FREE, Ordering::Release);
        pool::untake_paid(owner, Kind::MemObj, bytes);
        return Err(Error::NoMemory);
    };
    *o.tree.lock() = Some(tree);
    o.pages.store(pages, Ordering::Relaxed);
    o.present.store(0, Ordering::Relaxed);
    o.committed.store(pages, Ordering::Relaxed);
    o.pinned.store(false, Ordering::Relaxed);
    o.busy.store(false, Ordering::Relaxed);
    o.wired.store(0, Ordering::Relaxed);
    pool::bind(Kind::MemObj, id as u32, owner);
    o.refs.store(1, Ordering::Relaxed);
    o.state.store(LIVE, Ordering::Release);
    Ok(id as u32)
}

pub fn retain(id: u32) {
    if let Ok(o) = obj(id) {
        o.refs.fetch_add(1, Ordering::Relaxed);
    }
}

/// Последняя ссылка: объект — `DYING`, кадры и деньги вернёт `reap` (отложенная работа: здесь
/// могут держать блокировки CSpace и таблицы объектов, а кадров бывает много).
pub fn release(id: u32) {
    let Ok(o) = obj(id) else {
        return;
    };
    if o.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
        return;
    }
    o.state.store(DYING, Ordering::Release);
    DYING_SET[id as usize / 64].fetch_or(1 << (id % 64), Ordering::SeqCst);
    crate::cap::note_pending();
}

/// Отложенный разбор объектов без ссылок: кадры страниц и узлы индекса — в пул (пачками), деньги
/// — пулу, квота и ссылка на пул — ему же; слот свободен последним. Звать без блокировок.
pub fn reap() {
    REAPERS.fetch_add(1, Ordering::SeqCst);
    for (w, word) in DYING_SET.iter().enumerate() {
        let mut set = word.swap(0, Ordering::SeqCst);
        while set != 0 {
            let id = (w * 64) as u32 + set.trailing_zeros();
            set &= set - 1;
            if let Some(o) = OBJS.get(id as usize) {
                destroy(id, o);
            }
        }
    }
    REAPERS.fetch_sub(1, Ordering::SeqCst);
}

/// Довести разбор объектов без ссылок до конца — и тот, что идёт сейчас на другом ЦП-ядре:
/// в конце вызова, отпустившего последнюю ссылку (`HANDLE_CLOSE`, `ASPACE_UNMAP`, `DMA_UNMAP`),
/// перед событием о завершении процесса и в `POOL_INFO` — деньги к этому моменту вернулись.
/// Звать без блокировок. Ожидание чужого разбора ограничено (2 с), как `settle_teardowns`.
pub fn settle() {
    let idle = || {
        DYING_SET.iter().all(|w| w.load(Ordering::SeqCst) == 0)
            && REAPERS.load(Ordering::SeqCst) == 0
    };
    if idle() {
        return;
    }
    reap();
    let deadline = arch::counter().saturating_add(2 * arch::counter_freq());
    while REAPERS.load(Ordering::SeqCst) != 0 && arch::counter() < deadline {
        core::hint::spin_loop();
    }
}

/// Пачка кадров на возврат одним взятием блокировки кадров.
struct Batch {
    pas: [u64; 64],
    n: usize,
    kernel: bool,
}

impl Batch {
    fn new(kernel: bool) -> Batch {
        Batch {
            pas: [0; 64],
            n: 0,
            kernel,
        }
    }

    fn push(&mut self, pa: u64) {
        if self.n == self.pas.len() {
            self.flush();
        }
        self.pas[self.n] = pa;
        self.n += 1;
    }

    fn flush(&mut self) {
        if self.kernel {
            for &pa in &self.pas[..self.n] {
                let _ = frames::free(pa, 0, frames::KERNEL);
            }
        } else {
            frames::free_paid_batch(&self.pas[..self.n]);
        }
        self.n = 0;
    }
}

fn destroy(id: u32, o: &MemObj) {
    if o.state.load(Ordering::Acquire) != DYING {
        return;
    }
    let owner = o.pool();
    let mut nodes = Nodes::of(o);
    let mut batch = Batch::new(owner == pool::NONE);
    let tree = o.tree.lock().take();
    let pages = o.pages.load(Ordering::Relaxed);
    if let Some(t) = tree {
        t.destroy(&mut nodes, |e| {
            let pa = frame_of(e);
            if pa != 0 {
                batch.push(pa);
            }
        });
    }
    batch.flush();
    // Деньги — после кадров: списанное всегда обеспечено свободными кадрами.
    let unpaid = pages - o.committed.load(Ordering::Relaxed);
    let bytes = price(pages).map_or(0, |b| b - unpaid * granule());
    o.present.store(0, Ordering::Relaxed);
    o.committed.store(0, Ordering::Relaxed);
    // Владелец — до того, как слот станет свободным, квота — после; деньги — после кадров.
    let quota = pool::unbind(Kind::MemObj, id);
    o.state.store(FREE, Ordering::Release);
    pool::refund(owner, bytes);
    quota.finish();
}

/// Кадр страницы `index` под блокировкой индекса; оплаченной без кадра — выделить нулевую.
/// Не оплачена или снимается — `BAD_STATE`.
fn page_in(o: &MemObj, tree: &PageTree, index: u64) -> Result<u64, Error> {
    let mut nodes = Nodes::of(o);
    let e = tree.get(&nodes, index).ok_or(Error::OutOfRange)?;
    if e & (GONE | DYING_BIT) != 0 {
        return Err(Error::BadState);
    }
    if e != 0 {
        return Ok(e);
    }
    let pa = nodes.frame().ok_or(Error::NoMemory)?;
    tree.set(&mut nodes, index, pa);
    o.present.fetch_add(1, Ordering::Relaxed);
    Ok(pa)
}

/// Под блокировкой индекса живого объекта.
fn with_tree<R>(id: u32, f: impl FnOnce(&MemObj, &PageTree) -> Result<R, Error>) -> Result<R, Error> {
    let o = obj(id)?;
    let g = o.tree.lock();
    let tree = g.as_ref().ok_or(Error::BadState)?;
    f(o, tree)
}

/// Кадр страницы `index` (страницы ещё нет — нулевая).
fn page(id: u32, index: u64) -> Result<u64, Error> {
    with_tree(id, |o, t| page_in(o, t, index))
}

/// Размер, занятая кадрами и оплаченная память объекта, байт.
pub fn info(id: u32) -> Result<(u64, u64, u64), Error> {
    let o = obj(id)?;
    let g = granule();
    Ok((
        o.pages.load(Ordering::Relaxed) * g,
        o.present.load(Ordering::Relaxed) * g,
        o.committed.load(Ordering::Relaxed) * g,
    ))
}

/// Адрес для устройства (DMA) байта `offset` объекта: страница выделяется, если её ещё
/// нет, и живёт, пока жив объект (объект закрепляется — память он больше не вернёт). Пока
/// без SMMU — физический адрес.
pub fn dma_addr(id: u32, offset: u64) -> Result<u64, Error> {
    let g = granule();
    with_tree(id, |o, t| {
        o.pinned.store(true, Ordering::Relaxed);
        page_in(o, t, offset / g)
    })
    .map(|pa| pa + offset % g)
}

/// Выделить страницы объекта на первые `bytes` байт и вернуть адреса страниц в линейном
/// отображении ядра (не больше `out.len()` страниц). Страницы живут, пока жив объект, и он
/// закрепляется: так кольцо держит свою память.
pub fn pin_pages(id: u32, bytes: u64, out: &mut [usize]) -> Result<usize, Error> {
    let g = granule();
    with_tree(id, |o, t| {
        if bytes > o.pages.load(Ordering::Relaxed) * g {
            return Err(Error::OutOfRange);
        }
        let n = bytes.div_ceil(g) as usize;
        if n > out.len() {
            return Err(Error::OutOfRange);
        }
        o.pinned.store(true, Ordering::Relaxed);
        for (i, slot) in out.iter_mut().enumerate().take(n) {
            *slot = mm::phys_to_virt(page_in(o, t, i as u64)? as usize);
        }
        Ok(n)
    })
}

/// Диапазон страниц `[off, off + len)` объекта размером `size`: кратно `vm::ALIGN`, внутри.
fn page_range(off: u64, len: u64, size: u64) -> Result<(u64, u64), Error> {
    let aligned = |v: u64| v.is_multiple_of(abi::ALIGN);
    if len == 0 || !aligned(off) || !aligned(len) {
        return Err(Error::InvalidArgs);
    }
    let end = off.checked_add(len).filter(|&e| e <= size).ok_or(Error::OutOfRange)?;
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
/// регионов каждого — записи таблиц, сброс TLB (ADR 056); вынутые таблицы — после него.
fn unmap_everywhere(id: u32, off: u64, len: u64) {
    let end = off + len;
    for pid in 0..MAX_PROCESSES as u32 {
        let Ok(lock) = regions(pid) else {
            continue;
        };
        let mut retired = Retired::new();
        {
            let rs = lock.lock();
            let mut hit = false;
            for r in rs.iter().filter(|r| r.used && r.obj == id) {
                let (lo, hi) = (off.max(r.offset), end.min(r.offset + r.len));
                if lo >= hi {
                    continue;
                }
                let va = r.start + (lo - r.offset);
                let _ = process::mapper(pid).unmap(&mut store(pid), va, hi - lo, &mut retired);
                hit = true;
            }
            if hit {
                arch::tlb_flush_asid(process::asid(pid));
            }
        }
        free_retired(pid, &mut retired);
    }
}

/// Кадры `DYING` в `[start, end)` — в пул, записи — `GONE` (после снятия отображений).
fn drop_dying(o: &MemObj, t: &PageTree, start: u64, end: u64) {
    let mut batch = Batch::new(o.pool() == pool::NONE);
    let mut freed = 0;
    t.update(&mut Nodes::of(o), start, end, |_, e| {
        if e & DYING_BIT != 0 {
            batch.push(frame_of(e));
            freed += 1;
            GONE
        } else {
            e
        }
    });
    batch.flush();
    o.present.fetch_sub(freed, Ordering::Relaxed);
}

/// Многошаговая операция над объектом (возврат памяти, смена размера) — по одной: вторая —
/// `BUSY`. Флаг снимается и на отказе.
fn exclusive<R>(o: &MemObj, f: impl FnOnce() -> Result<R, Error>) -> Result<R, Error> {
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
pub fn decommit(id: u32, off: u64, len: u64) -> Result<(), Error> {
    let o = obj(id)?;
    exclusive(o, || {
        let (size, _, _) = info(id)?;
        let (start, end) = page_range(off, len, size)?;
        let (paid, framed) = with_tree(id, |o, t| {
            if o.pinned.load(Ordering::Relaxed) {
                return Err(Error::BadState);
            }
            Ok(mark_gone(o, t, start, end))
        })?;
        if framed != 0 {
            unmap_everywhere(id, off, len);
            let g = o.tree.lock();
            if let Some(t) = g.as_ref() {
                drop_dying(o, t, start, end);
            }
        }
        o.committed.fetch_sub(paid, Ordering::Relaxed);
        pool::refund(o.pool(), paid * granule());
        Ok(())
    })
}

/// Снова зафиксировать `[off, off + len)` (`MEMOBJ_COMMIT`): оплатить возвращённые страницы —
/// всё или ничего (`NO_MEMORY` у лимита пула); диапазон с возвращаемыми сейчас страницами —
/// `BUSY` (их ещё снимает чужой `decommit`).
pub fn commit(id: u32, off: u64, len: u64) -> Result<(), Error> {
    let (size, _, _) = info(id)?;
    let (start, end) = page_range(off, len, size)?;
    with_tree(id, |o, t| {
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
pub fn resize(id: u32, size: u64) -> Result<u64, Error> {
    let pages = pages_of(size)?;
    let o = obj(id)?;
    exclusive(o, || resize_exclusive(id, o, pages))
}

fn resize_exclusive(id: u32, o: &MemObj, pages: u64) -> Result<u64, Error> {
    let g = granule();
    let old = o.pages.load(Ordering::Relaxed);
    let cost = |n: u64| price(n).ok_or(Error::OutOfRange);
    if pages > old {
        let delta = cost(pages)? - cost(old)?;
        let mut gl = o.tree.lock();
        let t = gl.as_mut().ok_or(Error::BadState)?;
        pool::charge(o.pool(), delta)?;
        if !t.resize(&mut Nodes::of(o), pages, |_| {}) {
            pool::refund(o.pool(), delta);
            return Err(Error::NoMemory);
        }
        o.committed.fetch_add(pages - old, Ordering::Relaxed);
        o.pages.store(pages, Ordering::Relaxed);
        return Ok(pages * g);
    }
    if pages == old {
        return Ok(pages * g);
    }
    if tail_mapped(id, pages * g) {
        return Err(Error::BadState);
    }
    let (paid, framed) = with_tree(id, |o, t| {
        if o.pinned.load(Ordering::Relaxed) {
            return Err(Error::BadState);
        }
        let marked = mark_gone(o, t, pages, old);
        // Новые отображения хвоста не встанут (размер меньше), страницы хвоста не выдаются.
        o.pages.store(pages, Ordering::Relaxed);
        Ok(marked)
    })?;
    if framed != 0 {
        unmap_everywhere(id, pages * g, (old - pages) * g);
    }
    let mut gl = o.tree.lock();
    if let Some(t) = gl.as_mut() {
        drop_dying(o, t, pages, old);
        t.resize(&mut Nodes::of(o), pages, |_| {});
    }
    drop(gl);
    o.committed.fetch_sub(paid, Ordering::Relaxed);
    pool::refund(o.pool(), paid * g + (cost(old)? - cost(pages)?) - (old - pages) * g);
    Ok(pages * g)
}

/// Закреплённый объект памяти, доступный ядру словами (буферы трассировки, ADR 053): страницы
/// — один пробег смежных кадров (`wire`), объект держится ссылкой, которую `wire` берёт и
/// никогда не отдаёт, — страницы живут, пока живёт ядро. Смежность даёт адрес слова без
/// поиска страницы: запись самописца на горячем пути IPC — база плюс смещение (AID Labs, H12).
/// Слова — только атомарные: тот же объект отображается в EL0 (только чтение), и его могут
/// читать другие ЦП-ядра.
pub struct Wired {
    /// Адрес первого байта объекта в линейном отображении.
    base: usize,
    len: usize,
}

impl Wired {
    /// Строка из 8 слов по смещению `off` (выровнено на 64 и внутри объекта).
    #[inline(always)]
    pub fn line(&self, off: usize) -> Option<&'static [AtomicU64; 8]> {
        if !off.is_multiple_of(64) || off.checked_add(64)? > self.len {
            return None;
        }
        // SAFETY: страницы объекта — смежные кадры, выделенные `wire` и живущие, пока жив объект,
        // а он закреплён навсегда; адрес — в линейном отображении ядра (RW, Normal WB),
        // выровнен на 64, строка целиком внутри объекта; к памяти обращаются только атомарно
        // (ядро и читатели в EL0).
        Some(unsafe { &*((self.base + off) as *const [AtomicU64; 8]) })
    }

    /// Слово по смещению `off` (выровнено на 8, внутри объекта).
    pub fn word(&self, off: usize) -> Option<&'static AtomicU64> {
        if !off.is_multiple_of(8) {
            return None;
        }
        self.line(off & !63).map(|l| &l[(off % 64) / 8])
    }
}

/// Закрепить первые `bytes` байт объекта ядра `id` (`bytes` кратно 64), у которого ещё нет
/// страниц: выделить их одним пробегом смежных кадров из запаса ядра (`frames::alloc_run`,
/// каждый кадр — свой, как у любого объекта) и взять ссылку, которую ядро не отдаёт. Смежных
/// кадров нет — `NO_MEMORY` (буфер трассировки закрепляется при загрузке, сразу после запуска
/// аллокатора кадров).
pub fn wire(id: u32, bytes: u64) -> Result<Wired, Error> {
    if !bytes.is_multiple_of(64) || bytes == 0 {
        return Err(Error::InvalidArgs);
    }
    let (size, _, _) = info(id)?;
    if bytes > size {
        return Err(Error::OutOfRange);
    }
    let g = granule();
    let n = bytes.div_ceil(g);
    let pa = with_tree(id, |o, t| {
        if o.pool() != pool::NONE {
            return Err(Error::BadState);
        }
        let mut nodes = Nodes::of(o);
        if (0..n).any(|i| t.get(&nodes, i) != Some(0)) {
            return Err(Error::BadState);
        }
        let pa = frames::alloc_run(n, frames::KERNEL).map_err(|_| Error::NoMemory)?;
        // SAFETY: пробег из `n` кадров только что выдан и отображён линейно (RW).
        unsafe { core::ptr::write_bytes(mm::phys_to_virt(pa as usize) as *mut u8, 0, (n * g) as usize) };
        for i in 0..n {
            t.set(&mut nodes, i, pa + i * g);
        }
        o.present.fetch_add(n, Ordering::Relaxed);
        o.pinned.store(true, Ordering::Relaxed);
        Ok(pa)
    })?;
    retain(id);
    if let Some(o) = OBJS.get(id as usize) {
        o.wired.store(1, Ordering::Relaxed);
    }
    Ok(Wired {
        base: mm::phys_to_virt(pa as usize),
        len: bytes as usize,
    })
}

/// Живых объектов памяти программ (закреплённые ядром — `wired`; ждущие разбора — живые).
pub fn live() -> usize {
    OBJS.iter()
        .filter(|o| o.state.load(Ordering::Acquire) != FREE && o.wired.load(Ordering::Relaxed) == 0)
        .count()
}

/// Объектов, закреплённых ядром (буфер трассировки).
pub fn wired() -> usize {
    OBJS.iter()
        .filter(|o| o.state.load(Ordering::Acquire) == LIVE && o.wired.load(Ordering::Relaxed) != 0)
        .count()
}

#[derive(Clone, Copy)]
struct Region {
    used: bool,
    start: u64,
    len: u64,
    obj: u32,
    offset: u64,
    prot: u64,
    /// Права, которые позволяет capability объекта.
    max_prot: u64,
    /// Номер отображения (`map`): отличает регион от снятого и отображённого заново на том
    /// же месте — откат цепочки кольца снимает только свой (`unmap_exact`).
    version: u32,
}

impl Region {
    const EMPTY: Region = Region {
        used: false,
        start: 0,
        len: 0,
        obj: 0,
        offset: 0,
        prot: 0,
        max_prot: 0,
        version: 0,
    };

    fn contains(&self, va: u64) -> bool {
        self.used && va >= self.start && va - self.start < self.len
    }
}

static REGIONS: [SpinLock<[Region; MAX_REGIONS]>; MAX_PROCESSES] =
    [const { SpinLock::new([Region::EMPTY; MAX_REGIONS]) }; MAX_PROCESSES];

/// Номер следующего отображения (`Region::version`).
static NEXT_VERSION: AtomicU32 = AtomicU32::new(0);

fn regions(pid: u32) -> Result<&'static SpinLock<[Region; MAX_REGIONS]>, Error> {
    REGIONS.get(pid as usize).ok_or(Error::BadState)
}

fn attrs(prot: u64) -> Attrs {
    if prot & abi::PROT_WRITE != 0 {
        Attrs::USER_DATA
    } else if prot & abi::PROT_EXEC != 0 {
        Attrs::USER_TEXT
    } else {
        Attrs::USER_RODATA
    }
}

/// Права отображения: чтение обязательно, W и X вместе — нет, не шире `max`.
fn check_prot(prot: u64, max: u64) -> Result<(), Error> {
    let rwx = abi::PROT_READ | abi::PROT_WRITE | abi::PROT_EXEC;
    if prot & !rwx != 0
        || prot & abi::PROT_READ == 0
        || prot & (abi::PROT_WRITE | abi::PROT_EXEC) == (abi::PROT_WRITE | abi::PROT_EXEC)
    {
        return Err(Error::InvalidArgs);
    }
    if prot & !max != 0 {
        return Err(Error::AccessDenied);
    }
    Ok(())
}

/// Таблицы процесса `pid`: новые — кадры его пула, списанные при выделении (ADR 057).
fn store(pid: u32) -> FrameStore {
    let mm = mm::state();
    FrameStore::user(mm.granule, mm.linear_offset, pool::of_process(pid))
}

/// Поставить страницу региона в таблицы процесса `pid` (под блокировкой его регионов).
/// Новые таблицы страниц принадлежат процессу, учитываются в его кадрах и списываются с его
/// пула: денег нет — `NO_MEMORY` (отказ страницы уходит обработчику исключений). Страница не
/// оплачена (`MEMOBJ_DECOMMIT`) — `BAD_STATE`.
fn install(pid: u32, mapper: &Mapper, r: &Region, va: u64) -> Result<(), Error> {
    let g = granule();
    let index = (r.offset + (va - r.start)) / g;
    let pa = page(r.obj, index)?;
    let mut s = store(pid);
    let mapped = mapper.map(&mut s, va, pa, g, attrs(r.prot));
    process::add_pages(pid, s.count as u64);
    match mapped {
        Ok(()) | Err(MapError::Overlap) => {}
        Err(_) => return Err(Error::NoMemory),
    }
    if r.prot & abi::PROT_EXEC != 0 {
        let p = mm::phys_to_virt(pa as usize);
        arch::sync_icache(p, p + g as usize);
    }
    arch::mapping_barrier();
    Ok(())
}

/// Вернуть пулу таблицы процесса `pid`, вынутые из его дерева, и списать их с кадров процесса
/// (парно с `install`). Звать только после сброса TLB по его ASID (`arch::tlb_flush_asid`):
/// до него адрес таблицы мог жить в кэше обхода таблиц любого ЦП-ядра, где идут потоки
/// процесса, и обход по нему после повторной выдачи кадра пошёл бы по чужим данным.
fn free_retired(pid: u32, retired: &mut Retired) {
    if retired.is_empty() {
        return;
    }
    let (mut s, pool) = (store(pid), pool::of_process(pid));
    let mut freed = 0;
    while let Some(table) = retired.pop(&mut s) {
        // Не вернулась (двойное освобождение) — не списывается: расхождение покажет сверка.
        if frames::free(table, 0, pool).is_ok() {
            freed += 1;
        }
    }
    process::sub_pages(pid, freed);
}

/// Отобразить объект в процесс `pid`; в ответе — номер отображения (для `unmap_exact`).
#[allow(clippy::too_many_arguments)]
pub fn map(
    pid: u32,
    obj_id: u32,
    va: u64,
    offset: u64,
    len: u64,
    flags: u64,
    max_prot: u64,
) -> Result<u32, Error> {
    let prot = flags & !abi::POPULATE;
    check_prot(prot, max_prot)?;
    let aligned = |v: u64| v.is_multiple_of(abi::ALIGN);
    if len == 0 || !aligned(va) || !aligned(offset) || !aligned(len) {
        return Err(Error::InvalidArgs);
    }
    let end = va.checked_add(len).ok_or(Error::OutOfRange)?;
    if va < abi::MAP_BASE || end > abi::MAP_END {
        return Err(Error::OutOfRange);
    }
    let (size, _, _) = info(obj_id)?;
    if offset.checked_add(len).is_none_or(|e| e > size) {
        return Err(Error::OutOfRange);
    }
    let mut rs = regions(pid)?.lock();
    if rs
        .iter()
        .any(|r| r.used && va < r.start + r.len && r.start < end)
    {
        return Err(Error::AlreadyExists);
    }
    let i = rs.iter().position(|r| !r.used).ok_or(Error::NoResources)?;
    retain(obj_id);
    let version = NEXT_VERSION.fetch_add(1, Ordering::Relaxed);
    rs[i] = Region {
        used: true,
        start: va,
        len,
        obj: obj_id,
        offset,
        prot,
        max_prot,
        version,
    };
    if flags & abi::POPULATE != 0 {
        let (r, mapper, g) = (rs[i], process::mapper(pid), granule());
        let mut page_va = va;
        while page_va < end {
            if let Err(e) = install(pid, &mapper, &r, page_va) {
                // Не вышло целиком — региона нет вовсе. Сброс TLB — под блокировкой, как в
                // `unmap_where`.
                let mut retired = Retired::new();
                let _ = mapper.unmap(&mut store(pid), va, len, &mut retired);
                rs[i].used = false;
                arch::tlb_flush_asid(process::asid(pid));
                drop(rs);
                free_retired(pid, &mut retired);
                release(obj_id);
                return Err(e);
            }
            page_va += g;
        }
    }
    Ok(version)
}

/// Снять регион `[va, va + len)` целиком.
pub fn unmap(pid: u32, va: u64, len: u64) -> Result<(), Error> {
    unmap_where(pid, va, len, None)
}

/// Снять регион `[va, va + len)`, только если это отображение `version` (откат: регион
/// могли снять и отобразить заново — чужой не трогать).
pub fn unmap_exact(pid: u32, va: u64, len: u64, version: u32) -> Result<(), Error> {
    unmap_where(pid, va, len, Some(version))
}

/// Записи таблиц стираются, опустевшие таблицы вынимаются (ADR 056), и TLB сбрасывается ещё
/// под блокировкой регионов: отпусти её раньше — отказ страницы на другом ЦП-ядре поставил бы
/// на место вынутой таблицы новую до сброса, и в кэше обхода ещё жила бы прежняя (смена
/// действительной записи без break-before-make). Кадры таблиц — в пул после сброса, кадры
/// страниц — с последней ссылкой на объект (`release`).
fn unmap_where(pid: u32, va: u64, len: u64, version: Option<u32>) -> Result<(), Error> {
    let mut retired = Retired::new();
    let obj_id = {
        let mut rs = regions(pid)?.lock();
        let r = rs
            .iter_mut()
            .find(|r| {
                r.used && r.start == va && r.len == len && version.is_none_or(|v| r.version == v)
            })
            .ok_or(Error::NotFound)?;
        // Отказ (`WouldSplit`: блоков в регионах нет) ничего не меняет — `unmap` всё или ничего.
        process::mapper(pid)
            .unmap(&mut store(pid), va, len, &mut retired)
            .map_err(|_| Error::Internal)?;
        r.used = false;
        arch::tlb_flush_asid(process::asid(pid));
        r.obj
    };
    free_retired(pid, &mut retired);
    release(obj_id);
    Ok(())
}

/// Сменить права региона целиком (не шире данных при отображении). Всё или ничего: записи
/// таблиц меняются все разом или ни одна, запись региона — только после них; TLB
/// сбрасывается на любом исходе, так что права в таблицах, в TLB и в регионе не
/// расходятся.
pub fn protect(pid: u32, va: u64, len: u64, prot: u64) -> Result<(), Error> {
    let mut rs = regions(pid)?.lock();
    let r = rs
        .iter_mut()
        .find(|r| r.used && r.start == va && r.len == len)
        .ok_or(Error::NotFound)?;
    check_prot(prot, r.max_prot)?;
    let (mapper, mut s, g) = (process::mapper(pid), store(pid), granule());
    let exec = prot & abi::PROT_EXEC != 0;
    let done = mapper.protect_pages(&mut s, va, len, attrs(prot), |pa| {
        if exec {
            let p = mm::phys_to_virt(pa as usize);
            arch::sync_icache(p, p + g as usize);
        }
    });
    if done.is_ok() {
        r.prot = prot;
    }
    drop(rs);
    arch::tlb_flush_asid(process::asid(pid));
    done.map(|_| ()).map_err(|_| Error::Internal)
}

/// Обратиться к байту программы `pid` по `va` (страница EL0, для записи — ещё и
/// записываемая) под блокировкой её регионов: снятие региона ждёт эту блокировку, так что
/// страница не уйдёт, пока `f` с ней работает. Страницу региона, которой ещё нет,
/// подставляет как отказ — под той же блокировкой.
pub fn with_user_page<R>(
    pid: u32,
    va: u64,
    write: bool,
    f: impl FnOnce(*mut u8) -> R,
) -> Result<R, Error> {
    let lock = regions(pid)?;
    let rs = lock.lock();
    let mapper = process::mapper(pid);
    for attempt in 0..2 {
        if let Some((pa, attrs)) = mapper.translate(&store(pid), va)
            && attrs.user
        {
            if write && !attrs.write {
                return Err(Error::AccessDenied);
            }
            return Ok(f(mm::phys_to_virt(pa as usize) as *mut u8));
        }
        let page_va = align_down(va, granule());
        let region = rs.iter().find(|r| r.contains(page_va)).copied();
        let Some(r) = region.filter(|r| !write || r.prot & abi::PROT_WRITE != 0) else {
            break;
        };
        if attempt == 1 || install(pid, &mapper, &r, page_va).is_err() {
            break;
        }
    }
    Err(Error::WouldFault)
}

/// Отказ трансляции в EL0: подставить страницу региона. `false` — адрес не в регионе
/// или права не те (решает обработчик исключений).
pub fn fault(pid: u32, far: u64, write: bool, exec: bool) -> bool {
    let va = align_down(far, granule());
    let Ok(lock) = regions(pid) else {
        return false;
    };
    let rs = lock.lock();
    let Some(r) = rs.iter().find(|r| r.contains(va)).copied() else {
        return false;
    };
    if (write && r.prot & abi::PROT_WRITE == 0) || (exec && r.prot & abi::PROT_EXEC == 0) {
        return false;
    }
    install(pid, &process::mapper(pid), &r, va).is_ok()
}

/// У процесса `pid` нет регионов (новый процесс в слоте: регионы прежнего снял разбор, а
/// после разбора их не добавить — `user::pinned`).
pub fn regions_empty(pid: u32) -> bool {
    regions(pid).is_ok_and(|l| l.lock().iter().all(|r| !r.used))
}

/// Процесс разбирается: снять все регионы (кадры остаются у объектов). Звать до
/// разбора дерева таблиц — иначе оно освободило бы кадры объектов как свои.
pub fn release_process(pid: u32) {
    let Ok(lock) = regions(pid) else {
        return;
    };
    let mut objs = [0u32; MAX_REGIONS];
    let mut n = 0;
    let mut retired = Retired::new();
    {
        let mut rs = lock.lock();
        let mapper = process::mapper(pid);
        for r in rs.iter_mut().filter(|r| r.used) {
            let _ = mapper.unmap(&mut store(pid), r.start, r.len, &mut retired);
            r.used = false;
            objs[n] = r.obj;
            n += 1;
        }
        // Вынутые таблицы и кадры объектов уходят только после сброса: потоков у процесса уже
        // нет, но кэш обхода таблиц мог помнить их адреса.
        if n != 0 {
            arch::tlb_flush_asid(process::asid(pid));
        }
    }
    free_retired(pid, &mut retired);
    for &o in &objs[..n] {
        release(o);
    }
}
