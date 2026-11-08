//! Кадры физической памяти (раздел 7.1, веха M1.2): buddy поверх свободной карты,
//! метаданные — в ОЗУ через линейное отображение; каждый блок списывается с
//! пула (раздел 7.2). Buddy и пулы — под спин-блокировкой (M2.3: кадры берут все
//! ЦП-ядра); магазины кадров на ЦП-ядро — когда блокировка станет горячей.

use core::mem::size_of;

use aid_mm::buddy::MAX_ORDER;
use aid_mm::physmap::align_up;
use aid_mm::{Buddy, FrameMeta, FreeError, PoolError, Pools, RangeSet};

use crate::lock::SpinLock;
use crate::mm;
use crate::racy::InitCell;

/// Параметры аллокатора; после запуска не меняются.
pub struct Frames {
    pub kernel_pool: u16,
    pub shift: u32,
    pub max_order: usize,
    /// Кадров под управлением аллокатора (свободных на момент запуска).
    pub managed: u64,
    pub meta_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocError {
    NoMemory,
    Pool(PoolError),
}

/// Изменяемая часть: buddy и пулы.
struct State {
    buddy: Buddy<'static>,
    pools: Pools,
}

static FRAMES: InitCell<Frames> = InitCell::new();
static STATE: SpinLock<Option<State>> = SpinLock::ranked(crate::lock::rank::FRAMES, None);

pub fn get() -> &'static Frames {
    match FRAMES.get() {
        Some(f) => f,
        None => panic!("аллокатор кадров ещё не запущен"),
    }
}

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    match STATE.lock().as_mut() {
        Some(s) => f(s),
        None => panic!("аллокатор кадров ещё не запущен"),
    }
}

/// Забрать свободную карту у `mm` и построить buddy (после включения MMU).
pub fn init() {
    let mm = mm::state_mut();
    let shift = mm.granule.shift();
    let gsize = mm.granule.size();
    let (Some(first), Some(last)) = (mm.ram.as_slice().first(), mm.ram.as_slice().last()) else {
        panic!("нет ОЗУ");
    };
    let (base_pfn, frames) = (first.start >> shift, (last.end - first.start) >> shift);
    let meta_bytes = frames * size_of::<FrameMeta>() as u64;
    let Some(meta_pa) = mm.free.take(align_up(meta_bytes, gsize), gsize, 0) else {
        panic!("нет места под метаданные кадров ({meta_bytes} байт)");
    };
    let meta_va = mm::phys_to_virt(meta_pa as usize) as *mut FrameMeta;
    // SAFETY: диапазон только что изъят из свободной памяти, лежит в ОЗУ и отображён
    // линейно (RW); FrameMeta — простые поля, Buddy::new заполнит их целиком.
    let meta: &'static mut [FrameMeta] =
        unsafe { core::slice::from_raw_parts_mut(meta_va, frames as usize) };
    // Крупнейший блок — 1 ГиБ.
    let max_order = (30 - shift as usize + 1).min(MAX_ORDER);
    let mut buddy = Buddy::new(meta, base_pfn, max_order);
    for r in mm.free.as_slice() {
        buddy.add_free(r.start >> shift, r.size() >> shift);
    }
    // Источник памяти теперь только buddy.
    mm.free = RangeSet::new();
    let managed = buddy.free_frames();
    let mut pools = Pools::new();
    let bytes = managed << shift;
    let root = pools
        .create("система", None, bytes)
        .unwrap_or_else(|e| panic!("пул: {e:?}"));
    let kernel_pool = pools
        .create("ядро", Some(root), bytes)
        .unwrap_or_else(|e| panic!("пул: {e:?}"));
    *STATE.lock() = Some(State { buddy, pools });
    let frames = Frames {
        kernel_pool,
        shift,
        max_order,
        managed,
        meta_bytes,
    };
    if FRAMES.set(frames).is_err() {
        panic!("аллокатор кадров запущен дважды");
    }
}

/// Выделить 2^order кадров со списанием с пула; физический адрес начала.
pub fn alloc(order: usize, pool: u16) -> Result<u64, AllocError> {
    let shift = get().shift;
    let bytes = (1u64 << order) << shift;
    with_state(|s| {
        s.pools.charge(pool, bytes).map_err(AllocError::Pool)?;
        match s.buddy.alloc(order) {
            Some(pfn) => Ok(pfn << shift),
            None => {
                let _ = s.pools.uncharge(pool, bytes);
                Err(AllocError::NoMemory)
            }
        }
    })
}

/// `n` смежных кадров (пробег) из пула `pool`: каждый возвращается отдельно — `free(pa, 0, …)`,
/// как страница объекта памяти (`Buddy::alloc_run`).
pub fn alloc_run(n: u64, pool: u16) -> Result<u64, AllocError> {
    let shift = get().shift;
    let bytes = n.checked_mul(1u64 << shift).ok_or(AllocError::NoMemory)?;
    with_state(|s| {
        s.pools.charge(pool, bytes).map_err(AllocError::Pool)?;
        match s.buddy.alloc_run(n) {
            Some(pfn) => Ok(pfn << shift),
            None => {
                let _ = s.pools.uncharge(pool, bytes);
                Err(AllocError::NoMemory)
            }
        }
    })
}

/// Вернуть блок тому же пулу.
pub fn free(pa: u64, order: usize, pool: u16) -> Result<(), FreeError> {
    let shift = get().shift;
    with_state(|s| {
        s.buddy.free(pa >> shift, order)?;
        let _ = s.pools.uncharge(pool, (1u64 << order) << shift);
        Ok(())
    })
}

/// Порядок блока, вмещающего `bytes`.
pub fn order_for(bytes: usize) -> usize {
    let frames = bytes.div_ceil(1 << get().shift).max(1);
    frames.next_power_of_two().trailing_zeros() as usize
}

pub fn free_frames() -> u64 {
    with_state(|s| s.buddy.free_frames())
}

pub fn free_blocks(order: usize) -> u32 {
    with_state(|s| s.buddy.free_blocks(order))
}

/// Сколько байт списано с пула.
pub fn pool_used(pool: u16) -> u64 {
    with_state(|s| s.pools.get(pool).map_or(0, |p| p.used))
}

/// Инварианты buddy.
pub fn check() -> Result<(), &'static str> {
    with_state(|s| s.buddy.check())
}

/// Блок кадров ядра во владении: 2^order смежных кадров из пула ядра (выровнен на свой
/// размер — так устроен buddy), обнулённый при выдаче, возвращается в пул вместе со
/// значением. Доступ — 64-битными словами через линейное отображение, с проверкой границ;
/// обращения `volatile`: блок читает и пишет устройство (очереди и таблицы SMMU), и
/// порядок с ним задают барьеры `arch::dma_wmb`/`dma_rmb`.
pub struct Block {
    pa: u64,
    order: usize,
}

impl Block {
    pub fn alloc(order: usize) -> Option<Block> {
        let pa = alloc(order, get().kernel_pool).ok()?;
        let b = Block { pa, order };
        for i in 0..b.words() {
            b.put(i, 0);
        }
        Some(b)
    }

    /// Блок, вмещающий `bytes`.
    pub fn for_bytes(bytes: usize) -> Option<Block> {
        Block::alloc(order_for(bytes))
    }

    pub const fn pa(&self) -> u64 {
        self.pa
    }

    pub fn bytes(&self) -> usize {
        (1usize << self.order) << get().shift
    }

    pub fn words(&self) -> usize {
        self.bytes() / 8
    }

    fn word(&self, i: usize) -> *mut u64 {
        if i >= self.words() {
            panic!("слово {i} вне блока из {} слов", self.words());
        }
        (mm::phys_to_virt(self.pa as usize) + i * 8) as *mut u64
    }

    pub fn read(&self, i: usize) -> u64 {
        // SAFETY: блок наш (выдан пулу ядра и ещё не возвращён), отображён линейно (RW);
        // индекс проверен в `word`.
        unsafe { self.word(i).read_volatile() }
    }

    pub fn write(&mut self, i: usize, v: u64) {
        self.put(i, v);
    }

    fn put(&self, i: usize, v: u64) {
        // SAFETY: как в `read`.
        unsafe { self.word(i).write_volatile(v) }
    }
}

impl Drop for Block {
    fn drop(&mut self) {
        let _ = free(self.pa, self.order, get().kernel_pool);
    }
}
