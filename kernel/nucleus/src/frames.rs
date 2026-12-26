// SPDX-License-Identifier: Apache-2.0
//! Кадры физической памяти (раздел 7.1, веха M1.2; ADR 057): два buddy над непересекающимися
//! диапазонами — запас ядра (нижние кадры) и пул программ (остальные); метаданные — в ОЗУ через
//! линейное отображение, одним массивом на оба. Кадр программы выдаётся только со списанием с
//! её пула (`alloc` с номером пула) или оплаченным заранее (`alloc_paid`: страницы и узлы
//! индекса объекта памяти, списанные при фиксации). Лимит корневого пула программ — ёмкость их
//! buddy, а лимиты дочерних вырезаются из родителей (`aid_mm::pool`), поэтому сумма списаний не
//! больше ёмкости: выдача оплаченного кадра не отказывает, а исчерпание денег программами не
//! трогает запас ядра (таблицы ядра, TCB, отложенная работа берут кадры из своего buddy).
//! Buddy и пулы — под одной спин-блокировкой (лист порядка): проверка лимита и списание —
//! один шаг. Магазины кадров на ЦП-ядро — когда блокировка станет горячей.

use core::mem::size_of;

use aid_mm::buddy::{FrameIndex, MAX_ORDER};
use aid_mm::physmap::align_up;
use aid_mm::{Buddy, FrameMeta, FreeError, PoolError, Pools, RangeSet};

use crate::lock::SpinLock;
use crate::mm;
use crate::racy::InitCell;

/// «Пул» ядра: кадр из запаса ядра, без списания с пулов программ.
pub const KERNEL: u16 = u16::MAX;

/// Доля ОЗУ, которую ядро держит себе (1/8), но не меньше `KERNEL_MIN`, не больше `KERNEL_MAX`
/// и не больше половины. Расход ядра растёт с числом ЦП-ядер и устройств (стеки и данные
/// ЦП-ядер — до 128, хранилища каналов 64 × 64 КиБ, таблицы SMMU и доменов DMA, буфер
/// трассировки до 2 МиБ), а не с объёмом ОЗУ: в QEMU к концу прогона занято ≈ 1,2 МиБ.
const KERNEL_SHARE: u64 = 8;
const KERNEL_MIN: u64 = 32 << 20;
const KERNEL_MAX: u64 = 256 << 20;

/// Параметры аллокатора; после запуска не меняются.
pub struct Frames {
    /// Пул ядра (`KERNEL`): так зовут `alloc` за кадрами ядра.
    pub kernel_pool: u16,
    pub shift: u32,
    pub max_order: usize,
    /// Кадров под управлением аллокатора (свободных на момент запуска), всего.
    pub managed: u64,
    /// Из них — в запасе ядра и в пуле программ.
    pub kernel_frames: u64,
    pub user_frames: u64,
    /// Первый кадр пула программ: ниже — запас ядра.
    pub split_pfn: u64,
    pub meta_bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AllocError {
    NoMemory,
    Pool(PoolError),
}

/// Изменяемая часть: оба buddy и пулы программ.
struct State {
    kernel: Buddy<'static>,
    user: Buddy<'static>,
    pools: Pools,
    /// Кадров ядра выдано (байт) — для самопроверки и итогов.
    kernel_used: u64,
}

static FRAMES: InitCell<Frames> = InitCell::new();
static INDEX: InitCell<FrameIndex<'static>> = InitCell::new();
static STATE: SpinLock<Option<State>> = SpinLock::ranked(crate::lock::rank::FRAMES, None);

pub fn get() -> &'static Frames {
    match FRAMES.get() {
        Some(f) => f,
        None => panic!("аллокатор кадров ещё не запущен"),
    }
}

/// Параметры аллокатора, если он уже запущен (аварийная сводка — и до него).
pub fn try_get() -> Option<&'static Frames> {
    FRAMES.get()
}

/// Свободное и выданное для снимка (ADR 060).
pub struct Stats {
    /// Свободных кадров в запасе ядра и в пуле программ.
    pub kernel_free: u64,
    pub user_free: u64,
    /// Выдано ядру, байт.
    pub kernel_used: u64,
    /// Корневой пул программ: лимит и занято, байт.
    pub root: Option<(u64, u64)>,
}

/// Сводка кадров под блокировкой кадров; на аварийном пути (`crash`) блокировка не ждётся —
/// занята: `Err(Busy)`. До запуска аллокатора — `Ok(None)`.
pub fn stats(crash: bool, root: u16) -> Result<Option<Stats>, crate::lock::Busy> {
    STATE.peek(crash, |s| {
        s.as_ref().map(|s| Stats {
            kernel_free: s.kernel.free_frames(),
            user_free: s.user.free_frames(),
            kernel_used: s.kernel_used,
            root: s.pools.get(root).map(|p| (p.limit, p.used)),
        })
    })
}

/// Копия пула `id` (снимок); нет такого — `Ok(None)`.
pub fn pool(id: u16, crash: bool) -> Result<Option<aid_mm::Pool>, crate::lock::Busy> {
    STATE.peek(crash, |s| s.as_ref().and_then(|s| s.pools.get(id).copied()))
}

fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> R {
    match STATE.lock().as_mut() {
        Some(s) => f(s),
        None => panic!("аллокатор кадров ещё не запущен"),
    }
}

/// Граница запаса ядра: первые `kernel` свободных кадров (по возрастанию адреса).
fn split_point(free: &RangeSet, shift: u32, kernel: u64) -> u64 {
    let mut left = kernel;
    for r in free.as_slice() {
        let (start, n) = (r.start >> shift, r.size() >> shift);
        if n >= left {
            return start + left;
        }
        left -= n;
    }
    free.as_slice().last().map_or(0, |r| r.end >> shift)
}

/// Забрать свободную карту у `mm` и построить оба buddy (после включения MMU).
pub fn init() {
    let mm = mm::state();
    let mut free = mm.take_free();
    let shift = mm.granule.shift();
    let gsize = mm.granule.size();
    let map = FrameIndex::new(&mm.ram, mm.granule).expect("неверная карта кадров ОЗУ");
    assert!(INDEX.set(map).is_ok(), "повторная публикация индекса кадров");
    let index = INDEX.get().expect("нет индекса кадров");
    let frames = index.frames();
    let meta_bytes = frames as u64 * size_of::<FrameMeta>() as u64;
    let Some(meta_pa) = free.take(align_up(meta_bytes, gsize), gsize, 0) else {
        panic!("нет места под метаданные кадров ({meta_bytes} байт)");
    };
    let meta_va = meta_pa.wrapping_add(mm.linear_offset) as *mut FrameMeta;
    // SAFETY: диапазон только что изъят из свободной памяти, лежит в ОЗУ и отображён
    // линейно (RW). До создания типизированной ссылки инициализируем в том
    // числе дискриминанты FrameState (нулевое представление — Reserved).
    let meta: &'static mut [FrameMeta] = unsafe {
        core::ptr::write_bytes(meta_va, 0, frames);
        core::slice::from_raw_parts_mut(meta_va, frames)
    };
    let total: u64 = free.as_slice().iter().map(|r| r.size() >> shift).sum();
    let kernel = (total / KERNEL_SHARE)
        .clamp(KERNEL_MIN >> shift, KERNEL_MAX >> shift)
        .min(total / 2);
    let split = split_point(&free, shift, kernel);
    let first_user = index.before(split);
    let (kmeta, umeta) = meta.split_at_mut(first_user);
    // Крупнейший блок — 1 ГиБ.
    let max_order = (30 - shift as usize + 1).min(MAX_ORDER);
    let mut kbuddy = Buddy::indexed(kmeta, index, 0, max_order).expect("запас ядра вне ОЗУ");
    let mut ubuddy = Buddy::indexed(umeta, index, first_user, max_order).expect("пул программ вне ОЗУ");
    for r in free.as_slice() {
        let (start, end) = (r.start >> shift, r.end >> shift);
        if start < split {
            kbuddy.add_free(start, end.min(split) - start);
        }
        if end > split {
            let s = start.max(split);
            ubuddy.add_free(s, end - s);
        }
    }
    let (kernel_frames, user_frames) = (kbuddy.free_frames(), ubuddy.free_frames());
    assert_eq!((kernel_frames, user_frames), (kernel, total - kernel));
    *STATE.lock() = Some(State {
        kernel: kbuddy,
        user: ubuddy,
        pools: Pools::new(),
        kernel_used: 0,
    });
    let frames = Frames {
        kernel_pool: KERNEL,
        shift,
        max_order,
        managed: kernel_frames + user_frames,
        kernel_frames,
        user_frames,
        split_pfn: split,
        meta_bytes,
    };
    if FRAMES.set(frames).is_err() {
        panic!("аллокатор кадров запущен дважды");
    }
}

impl State {
    /// Взять блок: у ядра — из его запаса, у программы — списав с пула `pool`. Переход мягкого
    /// лимита отмечается для отложенного события (`pool::note_pressure`).
    fn take(&mut self, pool: u16, bytes: u64, get: impl FnOnce(&mut Buddy<'static>) -> Option<u64>) -> Result<u64, AllocError> {
        if pool == KERNEL {
            let pfn = get(&mut self.kernel).ok_or(AllocError::NoMemory)?;
            self.kernel_used += bytes;
            return Ok(pfn);
        }
        let crossed = self.pools.charge(pool, bytes).map_err(AllocError::Pool)?;
        match get(&mut self.user) {
            Some(pfn) => {
                if crossed {
                    crate::pool::note_pressure(pool);
                }
                Ok(pfn)
            }
            None => {
                // По построению не бывает (списанное обеспечено кадрами); откат — целиком.
                let _ = self.pools.uncharge(pool, bytes);
                Err(AllocError::NoMemory)
            }
        }
    }

    /// Buddy кадра `pfn`; `kernel` — каким его считает вызывающий (расхождение — отказ).
    fn buddy(&mut self, pfn: u64, kernel: bool) -> Result<&mut Buddy<'static>, FreeError> {
        let split = get().split_pfn;
        match (pfn < split, kernel) {
            (true, true) => Ok(&mut self.kernel),
            (false, false) => Ok(&mut self.user),
            _ => Err(FreeError::OutOfRange),
        }
    }
}

/// Выделить 2^order кадров: `pool` = `KERNEL` — из запаса ядра, иначе — из пула программ со
/// списанием с пула `pool`. Физический адрес начала.
pub fn alloc(order: usize, pool: u16) -> Result<u64, AllocError> {
    let shift = get().shift;
    let bytes = (1u64 << order) << shift;
    with_state(|s| s.take(pool, bytes, |b| b.alloc(order))).map(|pfn| pfn << shift)
}

/// `n` смежных кадров (пробег) из пула `pool`: каждый возвращается отдельно — `free(pa, 0, …)`,
/// как страница объекта памяти (`Buddy::alloc_run`).
pub fn alloc_run(n: u64, pool: u16) -> Result<u64, AllocError> {
    let shift = get().shift;
    let bytes = n.checked_mul(1u64 << shift).ok_or(AllocError::NoMemory)?;
    with_state(|s| s.take(pool, bytes, |b| b.alloc_run(n))).map(|pfn| pfn << shift)
}

/// Вернуть блок тому же пулу (кадр — своему buddy; деньги — пулу программ).
pub fn free(pa: u64, order: usize, pool: u16) -> Result<(), FreeError> {
    let shift = get().shift;
    let bytes = (1u64 << order) << shift;
    with_state(|s| {
        s.buddy(pa >> shift, pool == KERNEL)?.free(pa >> shift, order)?;
        if pool == KERNEL {
            s.kernel_used -= bytes;
        } else {
            let _ = s.pools.uncharge(pool, bytes);
        }
        Ok(())
    })
}

/// Кадр программы, уже оплаченный (страница или узел индекса объекта памяти: деньги списаны
/// при фиксации). По построению не отказывает; отказ — `NoMemory`.
pub fn alloc_paid() -> Result<u64, AllocError> {
    let shift = get().shift;
    with_state(|s| s.user.alloc(0).ok_or(AllocError::NoMemory)).map(|pfn| pfn << shift)
}

/// Вернуть оплаченный кадр (деньги возвращает владелец — `uncharge`).
pub fn free_paid(pa: u64) -> Result<(), FreeError> {
    let shift = get().shift;
    with_state(|s| s.buddy(pa >> shift, false)?.free(pa >> shift, 0))
}

/// Вернуть пачку оплаченных кадров одним взятием блокировки (разбор объекта памяти).
pub fn free_paid_batch(pas: &[u64]) -> usize {
    let shift = get().shift;
    with_state(|s| {
        pas.iter()
            .filter(|&&pa| {
                s.buddy(pa >> shift, false)
                    .is_ok_and(|b| b.free(pa >> shift, 0).is_ok())
            })
            .count()
    })
}

/// Списать `bytes` с пула программ (фиксация объекта памяти); переход мягкого лимита —
/// отложенное событие.
pub fn charge(pool: u16, bytes: u64) -> Result<(), PoolError> {
    let crossed = with_state(|s| s.pools.charge(pool, bytes))?;
    if crossed {
        crate::pool::note_pressure(pool);
    }
    Ok(())
}

/// Вернуть `bytes` пулу (после того как кадры, если были, вернулись в buddy).
pub fn uncharge(pool: u16, bytes: u64) -> Result<(), PoolError> {
    with_state(|s| s.pools.uncharge(pool, bytes))
}

/// Операция над пулами программ под блокировкой кадров (создание, ссылки, квоты, сведения).
pub fn with_pools<R>(f: impl FnOnce(&mut Pools) -> R) -> R {
    with_state(|s| f(&mut s.pools))
}

/// Порядок блока, вмещающего `bytes`.
pub fn order_for(bytes: usize) -> usize {
    let frames = bytes.div_ceil(1 << get().shift).max(1);
    frames.next_power_of_two().trailing_zeros() as usize
}

/// Свободных кадров: в запасе ядра и в пуле программ.
pub fn free_split() -> (u64, u64) {
    with_state(|s| (s.kernel.free_frames(), s.user.free_frames()))
}

pub fn free_frames() -> u64 {
    let (k, u) = free_split();
    k + u
}

/// Свободных блоков порядка `order` в запасе ядра.
pub fn free_blocks(order: usize) -> u32 {
    with_state(|s| s.kernel.free_blocks(order))
}

/// Сколько байт списано с пула (`KERNEL` — выдано ядру).
pub fn pool_used(pool: u16) -> u64 {
    with_state(|s| {
        if pool == KERNEL {
            s.kernel_used
        } else {
            s.pools.get(pool).map_or(0, |p| p.used)
        }
    })
}

/// Инварианты обоих buddy.
pub fn check() -> Result<(), &'static str> {
    with_state(|s| s.kernel.check().and_then(|()| s.user.check()))
}

/// Блок кадров ядра во владении: 2^order смежных кадров из запаса ядра (выровнен на свой
/// размер — так устроен buddy), обнулённый при выдаче, возвращается вместе со значением.
/// Доступ — 64-битными словами через линейное отображение, с проверкой границ; обращения
/// `volatile`: блок читает и пишет устройство (очереди и таблицы SMMU), и порядок с ним
/// задают барьеры `arch::dma_wmb`/`dma_rmb`.
pub struct Block {
    pa: u64,
    order: usize,
}

impl Block {
    pub fn alloc(order: usize) -> Option<Block> {
        let pa = alloc(order, KERNEL).ok()?;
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
        // SAFETY: блок наш (выдан из запаса ядра и ещё не возвращён), отображён линейно (RW);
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
        let _ = free(self.pa, self.order, KERNEL);
    }
}

/// Кадр только для данных ядра. Не публикует физический адрес,
/// поэтому устройству или процессу его передать нельзя.
pub struct PrivatePage(Block);

impl PrivatePage {
    pub fn new() -> Option<Self> {
        let pa = alloc(0, KERNEL).ok()?;
        zero(pa);
        Some(Self(Block { pa, order: 0 }))
    }

    pub fn data(&mut self) -> &mut [u8] {
        let start = mm::phys_to_virt(self.0.pa as usize);
        let len = self.0.bytes();
        // SAFETY: единственный владелец обнулённого кадра — PrivatePage.
        // Кадр целиком в линейной карте. Его адрес наружу не выдаётся,
        // а время жизни среза ограничено исключительным заёмом владельца.
        unsafe { core::slice::from_raw_parts_mut(start as *mut u8, len) }
    }
}

/// Вечный блок ядра из нулей под `len` элементов `T` (числа — допустим любой набор бит): кольцо
/// журнала ядра (ADR 060). Блок не возвращается, ссылок на него, кроме ответа, нет. Нет
/// памяти — `None`.
fn leak<T: Copy + Default>(len: usize) -> Option<&'static mut [T]> {
    let bytes = len.checked_mul(core::mem::size_of::<T>())?.max(1);
    let order = order_for(bytes);
    let pa = alloc(order, KERNEL).ok()?;
    let va = mm::phys_to_virt(pa as usize);
    // SAFETY: блок только что выдан из запаса ядра (никому больше не отдан и не вернётся),
    // отображён линейно (RW), выровнен по кадру — годится для любого `T` из чисел; размер не
    // меньше `bytes`. Обнулённый блок — допустимые значения `T`.
    unsafe {
        core::ptr::write_bytes(va as *mut u8, 0, (1usize << order) << get().shift);
        Some(core::slice::from_raw_parts_mut(va as *mut T, len))
    }
}

/// Вечный байтовый массив ядра (`leak`).
pub fn leak_bytes(len: usize) -> Option<&'static mut [u8]> {
    leak(len)
}

/// Вечный массив u32 ядра (`leak`).
pub fn leak_u32(len: usize) -> Option<&'static mut [u32]> {
    leak(len)
}

/// Обнулить кадр по физическому адресу (линейное отображение).
/// Для самопроверки возвращает шаг DC ZVA или 0 при memset.
pub fn zero(pa: u64) -> usize {
    let size = 1usize << get().shift;
    // SAFETY: кадр выдан вызывающему (взят из buddy, ещё никому
    // не отдан), отображён линейно в Normal WB (RW) после MMU.
    unsafe { crate::arch::zero_frame(mm::phys_to_virt(pa as usize), size) }
}
