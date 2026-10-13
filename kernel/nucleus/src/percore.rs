//! Данные ЦП-ядра — экземпляр ядра CI (раздел 3.5). В TPIDR текущего EL
//! (TPIDR_EL2 в режиме H, TPIDR_EL1 в K и E) лежит номер ЦП-ядра + 1: ноль
//! значит «ещё не задан» (boot.S обнуляет регистр при входе).
//!
//! Лёгкая часть (`PerCore`: стек, признак «в сети», нагрузка) — статический массив:
//! её читают другие ЦП-ядра. Тяжёлая (`CoreData`: таймеры, планировщик) — блок из
//! кадров у каждого ЦП-ядра в сети; её трогает только само ЦП-ядро (`CoreLocal`).

use core::cell::{Cell, UnsafeCell};
use core::marker::PhantomData;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use aid_time::TimerQueue;

use crate::smp::MAX_CORES;
use crate::{arch, frames, mm, sched, timer};

pub struct PerCore {
    pub mpidr: AtomicU64,
    pub stack_lo: AtomicUsize,
    pub stack_hi: AtomicUsize,
    pub online: AtomicU32,
    /// Пробуждений из простоя.
    pub wakeups: AtomicU64,
    /// Готовых потоков с этим домашним ЦП-ядром (включая исполняемый) — по ней
    /// размещаются новые потоки.
    pub load: AtomicU32,
    /// Счётчики планировщика этого ЦП-ядра: пишет только оно (`bump`), читают все.
    pub switches: AtomicU64,
    pub preemptions: AtomicU64,
    pub fp_switches: AtomicU64,
    pub throttles: AtomicU64,
    /// Быстрый путь IPC: прямых переключений (в `sched::stats().switches` они входят) и
    /// отказов (вызов ушёл обычному пути).
    pub ipc_fast: AtomicU64,
    pub ipc_slow: AtomicU64,
    /// `CoreData` этого ЦП-ядра (адрес в линейном отображении), 0 — ещё нет.
    data: AtomicUsize,
}

impl PerCore {
    const fn new() -> PerCore {
        PerCore {
            mpidr: AtomicU64::new(0),
            stack_lo: AtomicUsize::new(0),
            stack_hi: AtomicUsize::new(0),
            online: AtomicU32::new(0),
            wakeups: AtomicU64::new(0),
            load: AtomicU32::new(0),
            switches: AtomicU64::new(0),
            preemptions: AtomicU64::new(0),
            fp_switches: AtomicU64::new(0),
            throttles: AtomicU64::new(0),
            ipc_fast: AtomicU64::new(0),
            ipc_slow: AtomicU64::new(0),
            data: AtomicUsize::new(0),
        }
    }

    pub fn stack(&self) -> Option<(usize, usize)> {
        let (lo, hi) = (
            self.stack_lo.load(Ordering::Relaxed),
            self.stack_hi.load(Ordering::Relaxed),
        );
        (lo < hi).then_some((lo, hi))
    }
}

static CORES: [PerCore; MAX_CORES] = [const { PerCore::new() }; MAX_CORES];

#[inline]
pub fn get(index: usize) -> Option<&'static PerCore> {
    CORES.get(index)
}

/// Прибавить единицу к счётчику своего ЦП-ядра: пишет его только оно, поэтому без
/// атомарного сложения.
#[inline]
pub fn bump(counter: &AtomicU64) {
    counter.store(counter.load(Ordering::Relaxed) + 1, Ordering::Relaxed);
}

/// Сумма счётчика по всем ЦП-ядрам.
pub fn total(counter: impl Fn(&PerCore) -> &AtomicU64) -> u64 {
    CORES
        .iter()
        .map(|c| counter(c).load(Ordering::Relaxed))
        .sum()
}

/// Назначить текущему ЦП-ядру номер `index` и его стек.
pub fn set_current(index: usize, stack: (usize, usize)) {
    let core = &CORES[index];
    core.mpidr.store(arch::mpidr(), Ordering::Relaxed);
    core.stack_lo.store(stack.0, Ordering::Relaxed);
    core.stack_hi.store(stack.1, Ordering::Relaxed);
    arch::set_tpidr(index as u64 + 1);
}

/// Номер текущего ЦП-ядра, если он уже задан.
#[inline]
pub fn current_index() -> Option<usize> {
    (arch::tpidr() as usize)
        .checked_sub(1)
        .filter(|&i| i < MAX_CORES)
}

pub fn current() -> Option<&'static PerCore> {
    current_index().and_then(get)
}

/// Номер текущего ЦП-ядра — заодно свидетельство, что код исполняется на нём: ядро не
/// вытесняется и не переходит на другое ЦП-ядро посреди обработчика, так что номер верен,
/// пока жив кадр стека, который его держит. Ни передать (`!Send`), ни положить в общие
/// данные (`!Sync`) его нельзя. Так горячий путь читает TPIDR один раз.
#[derive(Clone, Copy)]
pub struct Here {
    index: usize,
    _local: PhantomData<*const ()>,
}

impl Here {
    pub fn index(self) -> usize {
        self.index
    }
}

/// Текущее ЦП-ядро, если его номер уже задан.
#[inline]
pub fn here() -> Option<Here> {
    current_index().map(|index| Here {
        index,
        _local: PhantomData,
    })
}

/// Данные, принадлежащие одному ЦП-ядру (раздел 17.1): доступ — только с него самого
/// и при замаскированных IRQ. Повторный вход (вложенный `with` на той же ячейке)
/// ловится, как у `RefCell`, — двух `&mut` на одни данные не бывает.
pub struct CoreLocal<T> {
    owner: usize,
    /// Внутри `with`. Трогает только владелец при замаскированных IRQ — атомик не нужен.
    busy: Cell<bool>,
    value: UnsafeCell<T>,
}

// SAFETY: значение и флаг `busy` трогает только ЦП-ядро-владелец, и только внутри
// `with`, где повторный вход исключён флагом `busy`, а IRQ замаскированы.
unsafe impl<T: Send> Sync for CoreLocal<T> {}

impl<T> CoreLocal<T> {
    pub const fn new(owner: usize, value: T) -> Self {
        CoreLocal {
            owner,
            busy: Cell::new(false),
            value: UnsafeCell::new(value),
        }
    }

    #[inline(always)]
    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        let daif = arch::irq_save();
        if arch::tpidr() != self.owner as u64 + 1 {
            foreign_core(self.owner);
        }
        let result = self.borrow(f);
        arch::irq_restore(daif);
        result
    }

    /// Заём на время жизни ответа, когда ЦП-ядро уже известно (`Here`), а IRQ уже
    /// замаскированы (обработчик исключения из EL0): ни TPIDR, ни DAIF второй раз не
    /// трогаются, и горячий путь обходится без замыкания.
    #[inline(always)]
    pub fn borrow_masked(&self, here: Here) -> LocalMut<'_, T> {
        debug_assert!(arch::irqs_masked(), "borrow_masked при разрешённых IRQ");
        if here.index != self.owner {
            foreign_core(self.owner);
        }
        if self.busy.replace(true) {
            reentered(self.owner);
        }
        LocalMut {
            cell: self,
            _local: PhantomData,
        }
    }

    /// Доступ к значению; ЦП-ядро уже проверено, IRQ замаскированы.
    #[inline(always)]
    fn borrow<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        if self.busy.replace(true) {
            reentered(self.owner);
        }
        // SAFETY: мы на ЦП-ядре-владельце (проверил вызывающий), IRQ замаскированы, флаг
        // busy поднят — других ссылок на значение нет.
        let result = f(unsafe { &mut *self.value.get() });
        self.busy.set(false);
        result
    }
}

/// Заём данных ЦП-ядра (`CoreLocal::borrow_masked`): пока он жив, повторный вход
/// ловится; IRQ замаскированы тем, кто взял заём.
pub struct LocalMut<'a, T> {
    cell: &'a CoreLocal<T>,
    _local: PhantomData<*const ()>,
}

impl<T> Deref for LocalMut<'_, T> {
    type Target = T;

    #[inline(always)]
    fn deref(&self) -> &T {
        // SAFETY: заём держит флаг busy на ЦП-ядре-владельце — других ссылок нет.
        unsafe { &*self.cell.value.get() }
    }
}

impl<T> DerefMut for LocalMut<'_, T> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: как в deref; `&mut self` исключает другие ссылки через заём.
        unsafe { &mut *self.cell.value.get() }
    }
}

impl<T> Drop for LocalMut<'_, T> {
    #[inline(always)]
    fn drop(&mut self) {
        self.cell.busy.set(false);
    }
}

#[cold]
#[inline(never)]
fn foreign_core(owner: usize) -> ! {
    panic!(
        "данные ЦП-ядра {owner} тронуты с ЦП-ядра {:?}",
        current_index()
    )
}

#[cold]
#[inline(never)]
fn reentered(owner: usize) -> ! {
    panic!("повторный вход в данные ЦП-ядра {owner}")
}

/// Тяжёлые данные ЦП-ядра.
pub struct CoreData {
    pub timers: CoreLocal<TimerQueue<(timer::Callback, u64)>>,
    pub sched: CoreLocal<sched::CoreSched>,
}

/// Выделить и заполнить `CoreData` ЦП-ядра `index` (зовёт загрузочное ЦП-ядро, до
/// запуска этого ЦП-ядра).
pub fn attach_data(index: usize) -> Result<(), &'static str> {
    let core = get(index).ok_or("нет такого ЦП-ядра")?;
    if core.data.load(Ordering::Acquire) != 0 {
        return Ok(());
    }
    let order = frames::order_for(core::mem::size_of::<CoreData>());
    let pa = frames::alloc(order, frames::get().kernel_pool)
        .map_err(|_| "нет памяти под данные ЦП-ядра")?;
    let ptr = mm::phys_to_virt(pa as usize) as *mut CoreData;
    // SAFETY: блок только что выдан, выровнен по кадру и отображён линейно (RW);
    // размера хватает (order_for).
    unsafe {
        ptr.write(CoreData {
            timers: CoreLocal::new(index, TimerQueue::new()),
            sched: CoreLocal::new(index, sched::CoreSched::new(core)),
        })
    };
    core.data.store(ptr as usize, Ordering::Release);
    Ok(())
}

/// `CoreData` ЦП-ядра `index`, если уже выделены.
#[inline]
pub fn data_of(index: usize) -> Option<&'static CoreData> {
    let addr = get(index)?.data.load(Ordering::Acquire);
    // SAFETY: адрес записан attach_data после полной инициализации блока; блок не
    // освобождается.
    (addr != 0).then(|| unsafe { &*(addr as *const CoreData) })
}

/// `CoreData` текущего ЦП-ядра.
pub fn data() -> &'static CoreData {
    match current_index().and_then(data_of) {
        Some(d) => d,
        None => panic!("у ЦП-ядра нет CoreData"),
    }
}
