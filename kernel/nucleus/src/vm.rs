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
//! При `decommit` индекс закрывает сразу весь диапазон для выдачи страниц и повторной фиксации.
//! Записи помечаются под блокировкой объекта (оплаченное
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

mod backing;
mod mapping;
pub mod pager;
mod reclaim;
pub mod ucb;
pub mod work;

use backing::{exclusive, unmap_everywhere};
pub use backing::{commit, decommit, resize};
pub use mapping::{map, protect, unmap, unmap_exact};
pub use reclaim::{Reclaim, Unmapped};

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use aid_abi::{Error, vm as abi};
use aid_mm::physmap::align_down;
use aid_mm::{Attrs, MapError, Mapper, NodeStore, PageTree, Retired};

use crate::lock::SpinLock;
use crate::mm::{self, FrameStore};
use crate::pool::{self, Kind};
use crate::process::{self, MAX_PROCESSES};
use crate::{arch, frames};

struct Index {
    tree: PageTree,
    pager: Option<pager::Pager>,
    /// Весь диапазон DECOMMIT закрыт для page_in и COMMIT ещё до
    /// первой пометки листа и вплоть до возврата оплаты. 0..0 — свободен.
    returning: core::ops::Range<u64>,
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
    *o.tree.lock() = Some(Index { tree, pager, returning: 0..0 });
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

const FRAME_BATCH: usize = 64;

/// Пачка кадров на возврат одним взятием блокировки кадров.
struct Batch {
    pas: [u64; FRAME_BATCH],
    n: usize,
    kernel: bool,
}

impl Batch {
    fn new(kernel: bool) -> Batch {
        Batch {
            pas: [0; FRAME_BATCH],
            n: 0,
            kernel,
        }
    }

    fn push(&mut self, pa: u64) {
        if self.n == self.pas.len() {
            self.flush();
        }
        self.collect(pa);
    }

    /// Только набор, без выдачи аллокатору: вызывающий ограничил
    /// порцию числом мест. Можно звать под блокировкой индекса.
    fn collect(&mut self, pa: u64) {
        self.pas[self.n] = pa;
        self.n += 1;
    }

    fn flush(&mut self) {
        if self.n == 0 {
            return;
        }
        if self.kernel {
            for &pa in &self.pas[..self.n] {
                let _ = frames::free(pa, 0, frames::KERNEL);
            }
        } else {
            let freed = frames::free_paid_batch(&self.pas[..self.n]);
            debug_assert_eq!(freed, self.n, "не все кадры пачки вернулись в пул");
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
    if let Some(Index { tree: t, mut pager, returning }) = tree {
        debug_assert!(returning.is_empty());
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
fn page_in(o: &MemObj, idx: &Index, index: u64) -> Result<u64, Error> {
    // За текущим размером — отказ, даже пока индекс ещё не обрезан (`resize`, AUD-01).
    if index >= o.pages.load(Ordering::Relaxed) {
        return Err(Error::OutOfRange);
    }
    if index < idx.returning.end && idx.returning.start <= index {
        return Err(Error::BadState);
    }
    let tree = &idx.tree;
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
fn with_index<R>(id: u32, f: impl FnOnce(&MemObj, &Index) -> Result<R, Error>) -> Result<R, Error> {
    let o = obj(id)?;
    let g = o.tree.lock();
    f(o, g.as_ref().ok_or(Error::BadState)?)
}

fn with_tree<R>(id: u32, f: impl FnOnce(&MemObj, &PageTree) -> Result<R, Error>) -> Result<R, Error> {
    with_index(id, |o, idx| f(o, &idx.tree))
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
    with_index(id, |o, idx| {
        if o.paged.load(Ordering::Relaxed) {
            return Err(Error::BadState);
        }
        // Закрепление — вместе с выдачей страницы и только на успехе (отказ — без изменений).
        let pa = page_in(o, idx, offset / g)?;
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
    with_index(id, |o, idx| {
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
            *slot = mm::phys_to_virt(page_in(o, idx, i as u64)? as usize);
        }
        // Под той же блокировкой индекса, что выдача страниц: возврат памяти либо видит
        // закрепление, либо уже пометил страницы (тогда `page_in` отказал выше).
        o.pinned.store(true, Ordering::Relaxed);
        Ok(n)
    })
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

/// Диапазон целиком проверен при создании. Внешний код может менять
/// только порядковый номер, из него в смещение проходят биты маски.
pub struct WiredRing {
    base: usize,
    mask: u64,
}

impl WiredRing {
    #[inline(always)]
    pub fn line(&self, index: u64) -> &'static [AtomicU64; 8] {
        let off = (index & self.mask) as usize * 64;
        // SAFETY: только `Wired::ring` создаёт диапазон. Вся строка
        // вплоть до номера mask внутри непрерывного пробега wire (RW,
        // Normal WB), выровнена на 64, не пересекает границу кадра.
        // Память закреплена навсегда, все обращения к словам атомарны.
        unsafe { &*((self.base + off) as *const [AtomicU64; 8]) }
    }
}

impl Wired {
    pub fn ring(&self, addr: aid_trace::RingAddr) -> Option<WiredRing> {
        const _: () = assert!(aid_trace::RECORD == 64);
        if !addr.fits(self.len) || self.base.checked_add(self.len).is_none() {
            return None;
        }
        Some(WiredRing { base: self.base + addr.base, mask: addr.mask })
    }

    /// Слово по смещению `off` (выровнено на 8, внутри объекта).
    pub fn word(&self, off: usize) -> Option<&'static AtomicU64> {
        if !off.is_multiple_of(8) {
            return None;
        }
        let row = self.ring(aid_trace::RingAddr { base: off & !63, mask: 0 })?;
        Some(&row.line(0)[(off % 64) / 8])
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
/// Владелец остановлен при завершении процесса. Регион занят до разбора.
const OP_ABANDONED: u8 = 4;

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
        self.used
            && !matches!(self.op, OP_UNMAP | OP_ABANDONED)
            && va >= self.start
            && va - self.start < self.len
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
    let (pa, prot) = with_index(r.obj, |o, idx| {
        let pa = page_in(o, idx, index)?;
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
