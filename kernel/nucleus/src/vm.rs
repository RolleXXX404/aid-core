// SPDX-License-Identifier: Apache-2.0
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

pub mod pager;
pub mod ucb;

struct Index {
    tree: PageTree,
    pager: Option<pager::Pager>,
}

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
    /// Страниц (гранул) в объекте. Меняется только под блокировкой индекса (`resize`), вместе с
    /// `committed`: `committed ≤ pages` под ней всегда.
    pages: AtomicU64,
    /// Страниц, доступных новым отображениям: `pages`, а пока идёт уменьшение — новый размер.
    /// `map` сверяет его под блокировкой регионов процесса, `resize` ставит его до обхода
    /// регионов (`tail_mapped`): регион за концом объекта не переживает уменьшение (AUD-01).
    limit: AtomicU64,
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
    tree: SpinLock<Option<Index>>,
    /// Вид неизменен с публикации LIVE до уничтожения объекта.
    paged: AtomicBool,
}

impl MemObj {
    const fn new() -> MemObj {
        MemObj {
            state: AtomicU32::new(FREE),
            refs: AtomicU32::new(0),
            pool: AtomicU32::new(0),
            pages: AtomicU64::new(0),
            limit: AtomicU64::new(0),
            present: AtomicU64::new(0),
            committed: AtomicU64::new(0),
            pinned: AtomicBool::new(false),
            busy: AtomicBool::new(false),
            wired: AtomicU32::new(0),
            tree: SpinLock::ranked(crate::lock::rank::MEMOBJ, None),
            paged: AtomicBool::new(false),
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
    e & !(GONE | DYING_BIT | aid_mm::pager::FLAGS)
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
    create_object(owner, size, None)
}

fn create_object(owner: u16, size: u64, pager: Option<pager::Pager>) -> Result<u32, Error> {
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
    let paged = pager.is_some();
    *o.tree.lock() = Some(Index { tree, pager });
    o.paged.store(paged, Ordering::Release);
    o.pages.store(pages, Ordering::Relaxed);
    o.limit.store(pages, Ordering::Relaxed);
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
    pager::reap();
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
    // Деньги — по самому индексу: не оплачены ровно записи `GONE` (их не больше страниц
    // индекса — вычитание без переполнения по построению); счётчики объекта сверяются с ним.
    let (mut pages, mut unpaid, mut framed) = (0, 0, 0);
    if let Some(Index { tree: t, mut pager }) = tree {
        if let Some(p) = pager.as_mut() {
            p.detach();
        }
        pages = t.pages();
        t.destroy(&mut nodes, |e| {
            if e == GONE {
                unpaid += 1;
                return;
            }
            // Ссылок нет — возврата памяти (`DYING`) идти не может.
            debug_assert_eq!(e & DYING_BIT, 0, "DYING в разбираемом объекте памяти");
            let pa = frame_of(e);
            if pa != 0 {
                framed += 1;
                batch.push(pa);
            }
        });
    }
    batch.flush();
    debug_assert_eq!(
        (pages, pages - unpaid, framed),
        (
            o.pages.load(Ordering::Relaxed),
            o.committed.load(Ordering::Relaxed),
            o.present.load(Ordering::Relaxed)
        ),
        "учёт объекта памяти {id} расходится с индексом (страниц, оплачено, кадров)"
    );
    // Деньги — после кадров: списанное всегда обеспечено свободными кадрами.
    let bytes = price(pages).map_or(0, |b| b - unpaid * granule());
    o.present.store(0, Ordering::Relaxed);
    o.committed.store(0, Ordering::Relaxed);
    // Владелец — до того, как слот станет свободным, квота — после; деньги — после кадров.
    let quota = pool::unbind(Kind::MemObj, id);
    o.paged.store(false, Ordering::Release);
    o.state.store(FREE, Ordering::Release);
    pool::refund(owner, bytes);
    quota.finish();
}

/// Кадр страницы `index` под блокировкой индекса; оплаченной без кадра — выделить нулевую.
/// Не оплачена или снимается — `BAD_STATE`.
fn page_in(o: &MemObj, tree: &PageTree, index: u64) -> Result<u64, Error> {
    // За текущим размером — отказ, даже пока индекс ещё не обрезан (`resize`, AUD-01).
    if index >= o.pages.load(Ordering::Relaxed) {
        return Err(Error::OutOfRange);
    }
    let mut nodes = Nodes::of(o);
    let e = tree.get(&nodes, index).ok_or(Error::OutOfRange)?;
    if e & (GONE | DYING_BIT) != 0 {
        return Err(Error::BadState);
    }
    if o.paged.load(Ordering::Relaxed) {
        // Ни копия ядра, ни POPULATE не ставят запрос от лица EL0.
        let pa = frame_of(e);
        return (pa != 0).then_some(pa).ok_or(Error::WouldFault);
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
    f(o, &tree.tree)
}

/// Размер, занятая кадрами и оплаченная память объекта, байт: снимок под блокировкой индекса
/// (счётчики меняются под ней же, поэтому оплачено не больше размера).
pub fn info(id: u32) -> Result<(u64, u64, u64), Error> {
    let g = granule();
    with_tree(id, |o, _| {
        Ok((
            o.pages.load(Ordering::Relaxed) * g,
            o.present.load(Ordering::Relaxed) * g,
            o.committed.load(Ordering::Relaxed) * g,
        ))
    })
}

/// Учёт объекта под блокировкой индекса: оплачено не больше размера (AUD-01).
fn check_paid(o: &MemObj) {
    debug_assert!(
        o.committed.load(Ordering::Relaxed) <= o.pages.load(Ordering::Relaxed),
        "объект памяти: оплачено больше размера"
    );
}

/// Адрес для устройства (DMA) байта `offset` объекта: страница выделяется, если её ещё
/// нет, и живёт, пока жив объект (объект закрепляется — память он больше не вернёт). Пока
/// без SMMU — физический адрес.
pub fn dma_addr(id: u32, offset: u64) -> Result<u64, Error> {
    let g = granule();
    with_tree(id, |o, t| {
        if o.paged.load(Ordering::Relaxed) {
            return Err(Error::BadState);
        }
        // Закрепление — вместе с выдачей страницы и только на успехе (отказ — без изменений).
        let pa = page_in(o, t, offset / g)?;
        o.pinned.store(true, Ordering::Relaxed);
        Ok(pa)
    })
    .map(|pa| pa + offset % g)
}

/// Выделить страницы объекта на первые `bytes` байт и вернуть адреса страниц в линейном
/// отображении ядра (не больше `out.len()` страниц). Страницы живут, пока жив объект, и он
/// закрепляется: так кольцо держит свою память.
pub fn pin_pages(id: u32, bytes: u64, out: &mut [usize]) -> Result<usize, Error> {
    let g = granule();
    with_tree(id, |o, t| {
        if o.paged.load(Ordering::Relaxed) {
            return Err(Error::BadState);
        }
        if bytes > o.pages.load(Ordering::Relaxed) * g {
            return Err(Error::OutOfRange);
        }
        let n = bytes.div_ceil(g) as usize;
        if n > out.len() {
            return Err(Error::OutOfRange);
        }
        for (i, slot) in out.iter_mut().enumerate().take(n) {
            *slot = mm::phys_to_virt(page_in(o, t, i as u64)? as usize);
        }
        // Под той же блокировкой индекса, что выдача страниц: возврат памяти либо видит
        // закрепление, либо уже пометил страницы (тогда `page_in` отказал выше).
        o.pinned.store(true, Ordering::Relaxed);
        Ok(n)
    })
}

/// Диапазон страниц `[off, off + len)` объекта из `pages` страниц: кратно `vm::ALIGN`, внутри.
/// Размер — под блокировкой индекса (`o.pages`), а не прочитанный до неё.
fn page_range(off: u64, len: u64, pages: u64) -> Result<(u64, u64), Error> {
    let size = pages * granule();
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
fn unmap_everywhere(id: u32, off: u64, len: u64, pause: bool) {
    let end = off + len;
    for pid in 0..MAX_PROCESSES as u32 {
        let Ok(lock) = regions(pid) else {
            continue;
        };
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
            let until = arch::counter()
                .saturating_add(arch::counter_freq() * aid_abi::decommit_fault::PAUSE_MS / 1000);
            while arch::counter() < until {
                core::hint::spin_loop();
            }
        }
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
pub fn decommit(id: u32, off: u64, len: u64, pause: bool) -> Result<(), Error> {
    let o = obj(id)?;
    if o.paged.load(Ordering::Relaxed) {
        return Err(Error::BadState);
    }
    exclusive(o, || {
        let (start, end, paid, framed) = with_tree(id, |o, t| {
            let (start, end) = page_range(off, len, o.pages.load(Ordering::Relaxed))?;
            if o.pinned.load(Ordering::Relaxed) {
                return Err(Error::BadState);
            }
            let (paid, framed) = mark_gone(o, t, start, end);
            o.committed.fetch_sub(paid, Ordering::Relaxed);
            check_paid(o);
            Ok((start, end, paid, framed))
        })?;
        if framed != 0 {
            unmap_everywhere(id, off, len, pause);
            let g = o.tree.lock();
            if let Some(Index { tree: t, .. }) = g.as_ref() {
                drop_dying(o, t, start, end);
            }
        }
        pool::refund(o.pool(), paid * granule());
        Ok(())
    })
}

/// Снова зафиксировать `[off, off + len)` (`MEMOBJ_COMMIT`): оплатить возвращённые страницы —
/// всё или ничего (`NO_MEMORY` у лимита пула); диапазон с возвращаемыми сейчас страницами —
/// `BUSY` (их ещё снимает чужой `decommit`). Один шаг под блокировкой индекса, и размер —
/// под ней же: хвост, который уменьшение уже пометило (и `pages` уже меньше), — за размером,
/// в оплату он не вернётся (AUD-01). С `decommit` фиксация сходится и в его середине: он
/// снимает оплату при пометке, она возвращает её за `GONE`, `drop_dying` трогает только `DYING`.
pub fn commit(id: u32, off: u64, len: u64) -> Result<(), Error> {
    with_tree(id, |o, t| {
        if o.paged.load(Ordering::Relaxed) {
            return Err(Error::BadState);
        }
        let (start, end) = page_range(off, len, o.pages.load(Ordering::Relaxed))?;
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
    }
    let mut gl = o.tree.lock();
    if let Some(Index { tree: t, .. }) = gl.as_mut() {
        drop_dying(o, t, pages, old);
        // В хвосте после `drop_dying` — только `GONE`: кадр туда не ставит ни `page_in` (индекс
        // за размером), ни `commit` (`exclusive`), так что обрезка кадров не теряет.
        t.resize(&mut Nodes::of(o), pages, |e| {
            debug_assert_eq!(e, GONE, "кадр в отрезаемом хвосте объекта памяти");
        });
    }
    drop(gl);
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
    /// Идущая порциями операция над регионом (`OP_*`, AUD-03): вторая — `BUSY`.
    op: u8,
}

/// Операций над регионом нет.
const OP_IDLE: u8 = 0;
/// `POPULATE`: страницы ставятся порциями; отказы страниц региона идут как обычно.
const OP_POPULATE: u8 = 1;
/// Снятие: записи стираются порциями; отказы страниц региона его уже не видят.
const OP_UNMAP: u8 = 2;
/// Смена прав: записи меняются порциями, запись региона — уже новая (отказ ставит страницу с
/// новыми правами).
const OP_PROTECT: u8 = 3;

/// Шагов обхода таблиц (страница или перешагнутая дыра — `Mapper::unmap_part`,
/// `protect_part`) за одно взятие блокировки регионов (AUD-03). Порция — не больше 128 записей
/// дважды (проверка и запись) и обрезка не больше 128 таблиц последнего уровня с предками
/// (≤ 128 × 4 × записей таблицы чтений), плюс сброс TLB по ASID: при 4K — до ≈ 260 тыс. чтений
/// (доли миллисекунды на железе, единицы миллисекунд в TCG) — постоянная, а не размер региона.
const STEP_BUDGET: usize = 128;
/// Страниц `POPULATE` за одно взятие блокировки регионов: каждая — кадр с обнулением (32 × 16
/// КиБ = 512 КиБ при 16K) и, может быть, таблицы; ≈ 0,1 мс на железе, единицы миллисекунд в TCG.
const POPULATE_CHUNK: u64 = 32;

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
        op: OP_IDLE,
    };

    /// Адрес в регионе, который принимает страницы (снимаемый — уже нет).
    fn contains(&self, va: u64) -> bool {
        self.used && self.op != OP_UNMAP && va >= self.start && va - self.start < self.len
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
    let (pa, prot) = with_tree(r.obj, |o, t| {
        let pa = page_in(o, t, index)?;
        let prot = if o.paged.load(Ordering::Relaxed) {
            r.prot & !abi::PROT_WRITE
        } else {
            r.prot
        };
        Ok((pa, prot))
    })?;
    map_frame(pid, mapper, va, pa, prot, false)
}

fn map_frame(pid: u32, mapper: &Mapper, va: u64, pa: u64, prot: u64, upgrade: bool) -> Result<(), Error> {
    let g = granule();
    let mut s = store(pid);
    let mapped = mapper.map(&mut s, va, pa, g, attrs(prot));
    process::add_pages(pid, s.count as u64);
    match mapped {
        Err(MapError::Overlap) if upgrade => {
            // Первая запись в чистую страницу. Отображение остаётся
            // на том же кадре, меняется только разрешение записи.
            mapper.protect(&mut s, va, g, attrs(prot)).map_err(|_| Error::Internal)?;
            arch::tlb_flush_asid(process::asid(pid));
        }
        Ok(()) | Err(MapError::Overlap) => {}
        Err(_) => return Err(Error::NoMemory),
    }
    if prot & abi::PROT_EXEC != 0 {
        let p = mm::phys_to_virt(pa as usize);
        arch::sync_icache(p, p + g as usize);
    }
    arch::mapping_barrier();
    Ok(())
}

/// Вернуть пулу таблицы процесса `pid`, вынутые из его дерева, и списать их с кадров процесса
/// (парно с `install`). Звать только после сброса TLB по его ASID (`arch::tlb_flush_asid`):
/// до него адрес таблицы мог жить в кэше обхода таблиц любого ЦП-ядра, где идут потоки
/// процесса, и обход по нему после повторной выдачи кадра пошёл бы по чужим данным. Процесс
/// `pid` не должен смениться и дойти до `free_aspace` раньше: свой (закреплён вызовом или это его
/// разбор) — после блокировки регионов, чужой — под ней (`unmap_everywhere`).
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
    let o = obj(obj_id)?;
    let obj_end = offset.checked_add(len).ok_or(Error::OutOfRange)?;
    let mut rs = regions(pid)?.lock();
    // Размер — под блокировкой регионов: уменьшение ставит `limit` до обхода регионов, так что
    // либо обход увидит этот регион (уменьшение — `BAD_STATE`), либо здесь виден новый предел.
    let g = granule();
    if obj_end > o.pages.load(Ordering::Relaxed) * g {
        return Err(Error::OutOfRange);
    }
    if obj_end > o.limit.load(Ordering::Relaxed) * g {
        return Err(Error::Busy);
    }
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
        op: if flags & abi::POPULATE != 0 { OP_POPULATE } else { OP_IDLE },
    };
    if flags & abi::POPULATE == 0 {
        return Ok(version);
    }
    // `POPULATE` — порциями по `POPULATE_CHUNK` страниц с отпусканием блокировки (AUD-03).
    // Регион занят (`OP_POPULATE`): снять его или сменить права — `BUSY`, а разбор процесса
    // ждёт закрепления его адресного пространства этим вызовом, так что между порциями регион
    // на месте (сверка `version`).
    let mapper = process::mapper(pid);
    let mut page_va = va;
    loop {
        let r = rs[i];
        let mut n = 0;
        while page_va < end && n < POPULATE_CHUNK {
            if let Err(e) = install(pid, &mapper, &r, page_va) {
                // Не вышло целиком — региона нет вовсе: снять поставленное (порциями).
                rs[i].op = OP_UNMAP;
                drop(rs);
                if unmap_region(pid, i, version).is_ok() {
                    // Другая нить могла встать в ожидание между порциями POPULATE.
                    pager::changed(pid, obj_id, offset, len);
                    release(obj_id);
                }
                return Err(e);
            }
            page_va += g;
            n += 1;
        }
        if page_va >= end {
            rs[i].op = OP_IDLE;
            return Ok(version);
        }
        drop(rs);
        rs = regions(pid)?.lock();
        if !(rs[i].used && rs[i].version == version) {
            debug_assert!(false, "регион, который заполняет POPULATE, снят");
            return Err(Error::Internal);
        }
    }
}

/// Снять отображения региона `i` (его `op` — `OP_UNMAP`, поставлен под блокировкой регионов)
/// порциями по `STEP_BUDGET` шагов с отпусканием блокировки между ними и освободить запись
/// региона; ответ — номер объекта (ссылку отпускает вызывающий). Пока идёт снятие, регион
/// занят: отказы страниц его не видят (`contains`), снять его или сменить права — `BUSY`,
/// отобразить на его месте — `ALREADY_EXISTS`. Каждая порция сбрасывает TLB ещё под
/// блокировкой (ADR 056), вынутые таблицы — пулу процесса после неё: процесс свой (закреплён
/// вызовом или это его разбор). Отказ (блок в регионе — по построению не бывает: регион ставит
/// только страницы) — регион остаётся, `INTERNAL`.
fn unmap_region(pid: u32, i: usize, version: u32) -> Result<u32, Error> {
    let lock = regions(pid)?;
    let mut from = 0;
    loop {
        let mut retired = Retired::new();
        let mut rs = lock.lock();
        let r = rs[i];
        debug_assert!(r.used && r.version == version && r.op == OP_UNMAP);
        let part = process::mapper(pid).unmap_part(
            &mut store(pid),
            r.start,
            r.len,
            from,
            STEP_BUDGET,
            &mut retired,
        );
        let next = match part {
            Ok((next, _)) => next,
            Err(_) => {
                debug_assert!(false, "блок в регионе процесса {pid}");
                rs[i].op = OP_IDLE;
                arch::tlb_flush_asid(process::asid(pid));
                drop(rs);
                free_retired(pid, &mut retired);
                return Err(Error::Internal);
            }
        };
        let done = next >= r.len;
        if done {
            rs[i].used = false;
            rs[i].op = OP_IDLE;
        }
        arch::tlb_flush_asid(process::asid(pid));
        drop(rs);
        free_retired(pid, &mut retired);
        if done {
            return Ok(r.obj);
        }
        from = next;
    }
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
/// страниц — с последней ссылкой на объект (`release`). Порциями (`unmap_region`, AUD-03);
/// регион, над которым идёт другая операция, — `BUSY`.
fn unmap_where(pid: u32, va: u64, len: u64, version: Option<u32>) -> Result<(), Error> {
    let (i, version, off) = {
        let mut rs = regions(pid)?.lock();
        let (i, r) = rs
            .iter_mut()
            .enumerate()
            .find(|(_, r)| {
                r.used && r.start == va && r.len == len && version.is_none_or(|v| r.version == v)
            })
            .ok_or(Error::NotFound)?;
        if r.op != OP_IDLE {
            return Err(Error::Busy);
        }
        r.op = OP_UNMAP;
        (i, r.version, r.offset)
    };
    let obj_id = unmap_region(pid, i, version)?;
    pager::changed(pid, obj_id, off, len);
    release(obj_id);
    Ok(())
}

/// Сменить права региона целиком (не шире данных при отображении). Порциями по `STEP_BUDGET`
/// шагов с отпусканием блокировки (AUD-03): запись региона получает новые права сразу (отказ
/// страницы между порциями ставит её уже с ними), записи таблиц меняются порцию за порцией, TLB
/// сбрасывается после каждой — к возврату права в таблицах, в TLB и в регионе одни. Отказа
/// части нет по построению (регион ставит только страницы, блоков в нём нет); регион, над
/// которым идёт другая операция, — `BUSY`.
pub fn protect(pid: u32, va: u64, len: u64, prot: u64) -> Result<(), Error> {
    let lock = regions(pid)?;
    let (i, version, id, off) = {
        let mut rs = lock.lock();
        let (i, r) = rs
            .iter_mut()
            .enumerate()
            .find(|(_, r)| r.used && r.start == va && r.len == len)
            .ok_or(Error::NotFound)?;
        if r.op != OP_IDLE {
            return Err(Error::Busy);
        }
        check_prot(prot, r.max_prot)?;
        r.op = OP_PROTECT;
        r.prot = prot;
        (i, r.version, r.obj, r.offset)
    };
    // Изменение прав региона само по себе не делает файл грязным.
    // Разрешение записи в PTE пейджера выдаёт только отказ записи.
    let prot = if obj(id)?.paged.load(Ordering::Relaxed) { prot & !abi::PROT_WRITE } else { prot };
    let (mapper, g) = (process::mapper(pid), granule());
    let exec = prot & abi::PROT_EXEC != 0;
    let mut from = 0;
    loop {
        let mut rs = lock.lock();
        debug_assert!(rs[i].used && rs[i].version == version && rs[i].op == OP_PROTECT);
        let part = mapper.protect_part(&mut store(pid), va, len, from, STEP_BUDGET, attrs(prot), |pa| {
            if exec {
                let p = mm::phys_to_virt(pa as usize);
                arch::sync_icache(p, p + g as usize);
            }
        });
        let (next, failed) = match part {
            Ok((next, _)) => (next, false),
            Err(_) => {
                debug_assert!(false, "блок в регионе процесса {pid}");
                (len, true)
            }
        };
        if next >= len {
            rs[i].op = OP_IDLE;
        }
        drop(rs);
        arch::tlb_flush_asid(process::asid(pid));
        if failed {
            return Err(Error::Internal);
        }
        if next >= len {
            pager::changed(pid, id, off, len);
            return Ok(());
        }
        from = next;
    }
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
                if rs.iter().any(|r| r.contains(va) && r.prot & abi::PROT_WRITE != 0
                    && obj(r.obj).is_ok_and(|o| o.paged.load(Ordering::Relaxed))) {
                    return Err(Error::WouldFault);
                }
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

/// Отказ в EL0. Успех означает повтор инструкции или ожидание поставки.
/// Отказ разрешения записи обрабатывается только у Paged.
pub fn fault(tid: u32, pid: u32, far: u64, write: bool, exec: bool, permission: bool) -> bool {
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
    let Ok(o) = obj(r.obj) else { return false };
    if !o.paged.load(Ordering::Relaxed) {
        return !permission && install(pid, &process::mapper(pid), &r, va).is_ok();
    }
    let index = (r.offset + va - r.start) / granule();
    let Ok(access) = pager::access(r.obj, o, tid, index, write) else { return false };
    let prot = if write { r.prot } else { r.prot & !abi::PROT_WRITE };
    let handled = access.frame.is_none_or(|pa| {
        map_frame(pid, &process::mapper(pid), va, pa, prot, write).is_ok()
    });
    drop(rs);
    access.complete(tid);
    handled
}

/// У процесса `pid` нет регионов (новый процесс в слоте: регионы прежнего снял разбор, а
/// после разбора их не добавить — `user::pinned`).
pub fn regions_empty(pid: u32) -> bool {
    regions(pid).is_ok_and(|l| l.lock().iter().all(|r| !r.used))
}

/// Процесс разбирается: снять все регионы (кадры остаются у объектов). Звать до
/// разбора дерева таблиц — иначе оно освободило бы кадры объектов как свои.
pub fn release_process(pid: u32) {
    // Поколение создателя уже сменилось, в том числе если копию порта
    // по-прежнему держит другой процесс.
    pager::disconnect_orphans();
    let Ok(lock) = regions(pid) else {
        return;
    };
    let mut todo = [(0usize, 0u32); MAX_REGIONS];
    let mut n = 0;
    {
        let mut rs = lock.lock();
        for (i, r) in rs.iter_mut().enumerate().filter(|(_, r)| r.used) {
            // Операций нет: их вызовы закрепили адресное пространство, разбор их дождался.
            debug_assert_eq!(r.op, OP_IDLE, "процесс {pid}: операция над регионом при разборе");
            r.op = OP_UNMAP;
            todo[n] = (i, r.version);
            n += 1;
        }
    }
    // Каждый регион — порциями (AUD-03); вынутые таблицы и кадры объектов уходят только после
    // сброса TLB: потоков у процесса уже нет, но кэш обхода таблиц мог помнить их адреса.
    for &(i, version) in &todo[..n] {
        if let Ok(obj) = unmap_region(pid, i, version) {
            release(obj);
        }
    }
}
