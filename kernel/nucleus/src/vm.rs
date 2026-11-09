//! Объекты памяти и регионы адресных пространств (разделы 7.3, 7.4, веха M2.6).
//!
//! MemObj (анонимный) — нулевая память: кадр страницы появляется при первом обращении
//! (отказ страницы) или сразу (`POPULATE`). Адреса кадров объекта лежат в одном
//! кадре-таблице. Объект можно отобразить в несколько процессов — общая память.
//!
//! Регион процесса — `[start, len) → (MemObj, offset)` с правами; W и X вместе запрещены,
//! права не шире данных capability объекта. Кадры принадлежат объекту, а не процессу:
//! снятие региона стирает записи таблиц, кадры живут, пока жив объект.
//!
//! Снятие региона вынимает опустевшие таблицы страниц (`Mapper::unmap`, ADR 056): запись
//! родителя обнуляется под блокировкой регионов, там же — сброс TLB по ASID (`TLBI ASIDE1IS`
//! снимает и промежуточные записи, `DSB ISH` ждёт его на всех ЦП-ядрах), и только после него
//! кадры таблиц возвращаются в пул и списываются с кадров процесса (`free_retired`).
//!
//! Порядок блокировок: регионы процесса → объект памяти.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use aid_abi::{Error, vm as abi};
use aid_mm::physmap::align_down;
use aid_mm::{Attrs, MapError, Mapper, Retired};

use crate::lock::SpinLock;
use crate::mm::{self, FrameStore};
use crate::process::{self, MAX_PROCESSES};
use crate::{arch, frames};

pub const MAX_MEMOBJS: usize = 64;
/// Регионов на процесс.
pub const MAX_REGIONS: usize = 32;

const FREE: u32 = 0;
const LIVE: u32 = 1;

pub struct MemObj {
    state: AtomicU32,
    refs: AtomicU32,
    /// Страниц (гранул) в объекте.
    pages: AtomicU32,
    /// Кадр-таблица с физическими адресами страниц (0 — страницы ещё нет).
    table: AtomicU64,
    committed: AtomicU32,
    /// Закреплён ядром навсегда (`wire`): не объект программ — сверка `live` его не считает.
    wired: AtomicU32,
    /// Выделение страниц: две нити не выделят одну страницу дважды.
    lock: SpinLock<()>,
}

impl MemObj {
    const fn new() -> MemObj {
        MemObj {
            state: AtomicU32::new(FREE),
            refs: AtomicU32::new(0),
            pages: AtomicU32::new(0),
            table: AtomicU64::new(0),
            committed: AtomicU32::new(0),
            wired: AtomicU32::new(0),
            lock: SpinLock::ranked(crate::lock::rank::MEMOBJ, ()),
        }
    }
}

static OBJS: [MemObj; MAX_MEMOBJS] = [const { MemObj::new() }; MAX_MEMOBJS];

fn granule() -> u64 {
    mm::state().granule.size()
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

/// Ячейка кадра-таблицы.
fn slot(table: u64, index: usize) -> *mut u64 {
    (mm::phys_to_virt(table as usize) + index * 8) as *mut u64
}

/// Наибольший объект: столько страниц, сколько адресов влезает в кадр-таблицу.
pub fn max_bytes() -> u64 {
    (granule() / 8) * granule()
}

/// Новый анонимный объект размером `size` (до `vm::ALIGN`) с одной ссылкой.
pub fn create(size: u64) -> Result<u32, Error> {
    if size == 0 {
        return Err(Error::InvalidArgs);
    }
    let size = size
        .checked_next_multiple_of(abi::ALIGN)
        .ok_or(Error::OutOfRange)?;
    if size > max_bytes() {
        return Err(Error::OutOfRange);
    }
    let (id, o) = OBJS
        .iter()
        .enumerate()
        .find(|(_, o)| {
            o.state
                .compare_exchange(FREE, LIVE, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        })
        .ok_or(Error::NoResources)?;
    let Ok(table) = frames::alloc(0, frames::get().kernel_pool) else {
        o.state.store(FREE, Ordering::Release);
        return Err(Error::NoMemory);
    };
    // SAFETY: кадр только что выдан и отображён линейно (RW).
    unsafe {
        core::ptr::write_bytes(
            mm::phys_to_virt(table as usize) as *mut u8,
            0,
            granule() as usize,
        )
    };
    o.table.store(table, Ordering::Relaxed);
    o.pages.store((size / granule()) as u32, Ordering::Relaxed);
    o.committed.store(0, Ordering::Relaxed);
    o.wired.store(0, Ordering::Relaxed);
    o.refs.store(1, Ordering::Release);
    Ok(id as u32)
}

pub fn retain(id: u32) {
    if let Ok(o) = obj(id) {
        o.refs.fetch_add(1, Ordering::Relaxed);
    }
}

/// Последняя ссылка: все кадры объекта — обратно в пул.
pub fn release(id: u32) {
    let Ok(o) = obj(id) else {
        return;
    };
    if o.refs.fetch_sub(1, Ordering::AcqRel) != 1 {
        return;
    }
    let pool = frames::get().kernel_pool;
    let table = o.table.swap(0, Ordering::AcqRel);
    for i in 0..o.pages.load(Ordering::Relaxed) as usize {
        // SAFETY: ссылок на объект больше нет — его кадр-таблицу трогаем только мы.
        let pa = unsafe { slot(table, i).read_volatile() };
        if pa != 0 {
            let _ = frames::free(pa, 0, pool);
        }
    }
    let _ = frames::free(table, 0, pool);
    o.state.store(FREE, Ordering::Release);
}

/// Кадр страницы `index`; страницы ещё нет — выделить нулевую.
fn page(id: u32, index: usize) -> Result<u64, Error> {
    let o = obj(id)?;
    if index >= o.pages.load(Ordering::Relaxed) as usize {
        return Err(Error::OutOfRange);
    }
    let _g = o.lock.lock();
    let cell = slot(o.table.load(Ordering::Relaxed), index);
    // SAFETY: ячейка кадра-таблицы живого объекта; выделение — под его блокировкой.
    let pa = unsafe { cell.read_volatile() };
    if pa != 0 {
        return Ok(pa);
    }
    let pa = frames::alloc(0, frames::get().kernel_pool).map_err(|_| Error::NoMemory)?;
    // SAFETY: кадр только что выдан и отображён линейно; ячейка — как выше.
    unsafe {
        core::ptr::write_bytes(
            mm::phys_to_virt(pa as usize) as *mut u8,
            0,
            granule() as usize,
        );
        cell.write_volatile(pa);
    }
    o.committed.fetch_add(1, Ordering::Relaxed);
    Ok(pa)
}

/// Размер и занятая память объекта, байт.
pub fn info(id: u32) -> Result<(u64, u64), Error> {
    let o = obj(id)?;
    let g = granule();
    Ok((
        u64::from(o.pages.load(Ordering::Relaxed)) * g,
        u64::from(o.committed.load(Ordering::Relaxed)) * g,
    ))
}

/// Адрес для устройства (DMA) байта `offset` объекта: страница выделяется, если её ещё
/// нет, и живёт, пока жив объект. Пока без SMMU — физический адрес.
pub fn dma_addr(id: u32, offset: u64) -> Result<u64, Error> {
    let g = granule();
    let pa = page(id, (offset / g) as usize)?;
    Ok(pa + offset % g)
}

/// Выделить страницы объекта на первые `bytes` байт и вернуть адреса страниц в
/// линейном отображении ядра (не больше `out.len()` страниц). Страницы живут, пока жив
/// объект: так кольцо закрепляет свою память.
pub fn commit(id: u32, bytes: u64, out: &mut [usize]) -> Result<usize, Error> {
    let (size, _) = info(id)?;
    if bytes > size {
        return Err(Error::OutOfRange);
    }
    let g = granule();
    let n = bytes.div_ceil(g) as usize;
    if n > out.len() {
        return Err(Error::OutOfRange);
    }
    for (i, slot) in out.iter_mut().enumerate().take(n) {
        *slot = mm::phys_to_virt(page(id, i)? as usize);
    }
    Ok(n)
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

/// Закрепить первые `bytes` байт объекта `id` (`bytes` кратно 64), у которого ещё нет страниц:
/// выделить их одним пробегом смежных кадров (`frames::alloc_run`, каждый кадр — свой, как у
/// любого объекта) и взять ссылку, которую ядро не отдаёт. Смежных кадров нет — `NO_MEMORY`
/// (буфер трассировки закрепляется при загрузке, сразу после запуска аллокатора кадров).
pub fn wire(id: u32, bytes: u64) -> Result<Wired, Error> {
    if !bytes.is_multiple_of(64) || bytes == 0 {
        return Err(Error::InvalidArgs);
    }
    let (size, _) = info(id)?;
    if bytes > size {
        return Err(Error::OutOfRange);
    }
    let g = granule();
    let n = bytes.div_ceil(g) as usize;
    let o = obj(id)?;
    let pa = {
        let _g = o.lock.lock();
        let table = o.table.load(Ordering::Relaxed);
        // SAFETY: ячейки кадра-таблицы живого объекта (индексы — меньше его страниц: `bytes` не
        // больше размера); читаем под блокировкой выделения страниц.
        if (0..n).any(|i| unsafe { slot(table, i).read_volatile() } != 0) {
            return Err(Error::BadState);
        }
        let pa = frames::alloc_run(n as u64, frames::get().kernel_pool)
            .map_err(|_| Error::NoMemory)?;
        // SAFETY: пробег из `n` кадров только что выдан и отображён линейно (RW); ячейки
        // кадра-таблицы — как выше, под блокировкой выделения.
        unsafe {
            core::ptr::write_bytes(mm::phys_to_virt(pa as usize) as *mut u8, 0, n * g as usize);
            for i in 0..n {
                slot(table, i).write_volatile(pa + i as u64 * g);
            }
        }
        o.committed.fetch_add(n as u32, Ordering::Relaxed);
        pa
    };
    retain(id);
    o.wired.store(1, Ordering::Relaxed);
    Ok(Wired {
        base: mm::phys_to_virt(pa as usize),
        len: bytes as usize,
    })
}

/// Живых объектов памяти.
/// Живых объектов памяти программ (закреплённые ядром — `wired`).
pub fn live() -> usize {
    OBJS.iter()
        .filter(|o| o.state.load(Ordering::Acquire) == LIVE && o.wired.load(Ordering::Relaxed) == 0)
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

fn store() -> FrameStore {
    let mm = mm::state();
    FrameStore::new(mm.granule, mm.linear_offset)
}

/// Поставить страницу региона в таблицы процесса `pid` (под блокировкой его регионов).
/// Новые таблицы страниц принадлежат процессу и учитываются в его кадрах.
fn install(pid: u32, mapper: &Mapper, r: &Region, va: u64) -> Result<(), Error> {
    let g = granule();
    let index = ((r.offset + (va - r.start)) / g) as usize;
    let pa = page(r.obj, index)?;
    let mut s = store();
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
    let (mut s, pool) = (store(), frames::get().kernel_pool);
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
    let (size, _) = info(obj_id)?;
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
                let _ = mapper.unmap(&mut store(), va, len, &mut retired);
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
            .unmap(&mut store(), va, len, &mut retired)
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
    let (mapper, mut s, g) = (process::mapper(pid), store(), granule());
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
        if let Some((pa, attrs)) = mapper.translate(&store(), va)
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
            let _ = mapper.unmap(&mut store(), r.start, r.len, &mut retired);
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
