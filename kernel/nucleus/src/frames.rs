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
use crate::racy::RacyCell;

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

static FRAMES: RacyCell<Option<Frames>> = RacyCell::new(None);
static STATE: SpinLock<Option<State>> = SpinLock::new(None);

pub fn get() -> &'static Frames {
    // SAFETY: FRAMES пишется один раз в init (до запуска вторичных ЦП-ядер), дальше
    // только читается.
    match unsafe { (*FRAMES.get()).as_ref() } {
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
    // SAFETY: единственная запись; работает одно ЦП-ядро.
    unsafe {
        *FRAMES.get() = Some(Frames {
            kernel_pool,
            shift,
            max_order,
            managed,
            meta_bytes,
        })
    };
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
