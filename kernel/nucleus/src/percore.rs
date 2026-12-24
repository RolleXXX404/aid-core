// SPDX-License-Identifier: Apache-2.0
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


use crate::smp::MAX_CORES;
use crate::{arch, frames, mm, sched, timer};

pub const START_WAIT: u32 = 0;
pub const START_ARRIVED: u32 = 1;
pub const START_CANCELLED: u32 = 2;

pub struct PerCore {
    pub mpidr: AtomicU64,
    pub stack_lo: AtomicUsize,
    pub stack_hi: AtomicUsize,
    pub online: AtomicU32,
    /// Встреча при запуске (AUD2-03): `START_WAIT` → вторичное ЦП-ядро, войдя в Rust,
    /// ставит `START_ARRIVED`; загрузочное, не дождавшись, — `START_CANCELLED` (CAS: решает
    /// первый). Опоздавшее ЦП-ядро, найдя отмену, паркуется, а не входит в планировщик.
    pub start: AtomicU32,
    /// Пробуждений из простоя.
    pub wakeups: AtomicU64,
    /// Время простоя (WFI), такты счётчика: пишет только само ЦП-ядро (`add`).
    pub idle_ticks: AtomicU64,
    /// Текущий поток + 1 (0 — простой): зеркало планировщика для снимка (ADR 060), пишет
    /// само ЦП-ядро при смене текущего.
    pub running: AtomicU32,
    /// Принятых звонков почтового ящика (SGI): пишет само ЦП-ядро.
    pub ipis: AtomicU64,
    /// Остановлено сигналом «стоп» (паника, сторож; ADR 060): 1 — стоит с маской IRQ.
    pub stopped: AtomicU32,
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
    /// Прерываний таймера этого ЦП-ядра (самопроверка `timers` считает только свои: у
    /// других ЦП-ядер в простое — свои сроки).
    pub timer_irqs: AtomicU64,
    /// Наибольшая глубина стека ядра, байт: меряет само ЦП-ядро (`measure_stack`).
    pub stack_peak: AtomicUsize,
    /// Замеров стека: растёт после каждого — по нему ждут ответа на просьбу замерить.
    pub stack_marks: AtomicU64,
    /// `CoreData` этого ЦП-ядра (адрес в линейном отображении), 0 — ещё нет.
    data: AtomicUsize,
}

impl PerCore {
    /// Вторичное ЦП-ядро вошло в Rust (MMU включён — CAS разрешён): `false` — загрузочное уже
    /// отказалось его ждать (паркуйся).
    pub fn arrive(&self) -> bool {
        self.start
            .compare_exchange(START_WAIT, START_ARRIVED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Загрузочное ЦП-ядро больше не ждёт: `false` — вторичное успело прийти (ждать его
    /// «в сети» дальше).
    pub fn cancel_start(&self) -> bool {
        self.start
            .compare_exchange(START_WAIT, START_CANCELLED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    const fn new() -> PerCore {
        PerCore {
            mpidr: AtomicU64::new(0),
            stack_lo: AtomicUsize::new(0),
            stack_hi: AtomicUsize::new(0),
            online: AtomicU32::new(0),
            start: AtomicU32::new(START_WAIT),
            wakeups: AtomicU64::new(0),
            idle_ticks: AtomicU64::new(0),
            running: AtomicU32::new(0),
            ipis: AtomicU64::new(0),
            stopped: AtomicU32::new(0),
            load: AtomicU32::new(0),
            switches: AtomicU64::new(0),
            preemptions: AtomicU64::new(0),
            fp_switches: AtomicU64::new(0),
            throttles: AtomicU64::new(0),
            ipc_fast: AtomicU64::new(0),
            ipc_slow: AtomicU64::new(0),
            timer_irqs: AtomicU64::new(0),
            stack_peak: AtomicUsize::new(0),
            stack_marks: AtomicU64::new(0),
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

/// Прибавить `n` к счётчику своего ЦП-ядра (как `bump`).
#[inline]
pub fn add(counter: &AtomicU64, n: u64) {
    counter.store(counter.load(Ordering::Relaxed).wrapping_add(n), Ordering::Relaxed);
}

/// Сумма счётчика по всем ЦП-ядрам.
pub fn total(counter: impl Fn(&PerCore) -> &AtomicU64) -> u64 {
    CORES
        .iter()
        .map(|c| counter(c).load(Ordering::Relaxed))
        .sum()
}

/// Узор незанятого стека ядра: глубину стека меряют по самому нижнему слову без него.
/// Замер (`stack_peaks`, `@aid:stack`) показывает запас до защитной страницы.
const PAINT: u64 = 0x57ac_57ac_57ac_57ac;
/// Метка в нижнем слове стека (как `CONFIG_SCHED_STACK_END_CHECK` в Linux): стёрта — стек
/// исчерпан, и переполнение уже портит соседние кадры. Сверяет планировщик
/// (`check_stack_end`) — так исчерпание даёт внятную панику, а не тихую порчу памяти.
const STACK_END: u64 = 0x57ac_e2d0_57ac_e2d0;
/// Запас ниже текущего кадра, который закраска своего стека не трогает.
const PAINT_GAP: usize = 4096;

/// Закрасить узором стек `[lo, hi)`, на котором ещё никто не исполняется (стек вторичного
/// ЦП-ядра до его запуска); в нижнее слово — метку конца.
pub fn paint_stack(lo: usize, hi: usize) {
    let lo = lo.next_multiple_of(8);
    let mut p = lo;
    while p + 8 <= hi {
        let v = if p == lo { STACK_END } else { PAINT };
        // SAFETY: [lo, hi) — блок стека, только что выданный под это ЦП-ядро и отображённый
        // линейно на запись (или часть своего стека ниже текущего кадра); на нём никто не
        // исполняется, слово выровнено на 8.
        unsafe { (p as *mut u64).write_volatile(v) };
        p += 8;
    }
}

/// Метка конца стека текущего ЦП-ядра цела; стёрта — паника: стек исчерпан. Звать на самом
/// ЦП-ядре (планировщик, простой).
#[inline]
pub fn check_stack_end() {
    let Some((lo, _)) = current().and_then(PerCore::stack) else {
        return;
    };
    // SAFETY: нижнее слово стека этого ЦП-ядра, выровнено на 8 (`paint_stack`); ниже своего
    // кадра его пишет только само ЦП-ядро, а оно исполняет эту проверку.
    let end = unsafe { (lo.next_multiple_of(8) as *const u64).read_volatile() };
    if end != STACK_END {
        stack_exhausted();
    }
}

/// Самопроверка `stackend`: стереть метку конца стека текущего ЦП-ядра, как её стёрло бы
/// переполнение.
pub fn clobber_stack_end() {
    if let Some((lo, _)) = current().and_then(PerCore::stack) {
        // SAFETY: нижнее слово своего стека, ниже текущего кадра; пишет только это ЦП-ядро.
        unsafe { (lo.next_multiple_of(8) as *mut u64).write_volatile(PAINT) };
    }
}

#[cold]
#[inline(never)]
fn stack_exhausted() -> ! {
    panic!("стек ядра этого ЦП-ядра исчерпан: метка конца стёрта — переполнение");
}

/// Закрасить свободную часть стека текущего ЦП-ядра — ниже текущего кадра с запасом
/// (загрузочное ЦП-ядро: его стек уже в работе). Звать с замаскированными IRQ.
pub fn paint_own_stack() {
    let Some((lo, _)) = current().and_then(PerCore::stack) else {
        return;
    };
    let here = 0u8;
    let sp = core::hint::black_box(core::ptr::addr_of!(here)) as usize;
    if let Some(top) = sp.checked_sub(PAINT_GAP).filter(|&t| t > lo) {
        paint_stack(lo, top);
    }
}

/// Замерить глубину стека текущего ЦП-ядра: от вершины до самого нижнего слова без узора.
/// Слова ниже своего кадра пишет только само ЦП-ядро, а оно сейчас здесь (IRQ замаскированы
/// входом в обработчик или вызывающим), — поэтому чужой стек меряет его владелец, по
/// просьбе `ipi::Work::StackMark`.
pub fn measure_stack(_: u32) {
    let Some(core) = current() else {
        return;
    };
    let Some((lo, hi)) = core.stack() else {
        return;
    };
    let here = 0u8;
    let sp = core::hint::black_box(core::ptr::addr_of!(here)) as usize;
    // Нижнее слово — метка конца (`STACK_END`), узор — над ней; стёртая метка — весь стек.
    let mut p = lo.next_multiple_of(8) + 8;
    while p + 8 <= sp.min(hi) {
        // SAFETY: p — в стеке этого ЦП-ядра, ниже текущего кадра и выровнен на 8; ниже
        // кадра никто, кроме этого ЦП-ядра, не пишет, а оно исполняет этот цикл.
        if unsafe { (p as *const u64).read_volatile() } != PAINT {
            break;
        }
        p += 8;
    }
    // SAFETY: как в цикле выше — нижнее слово своего стека.
    let end = unsafe { (lo.next_multiple_of(8) as *const u64).read_volatile() };
    let peak = if end == STACK_END { hi - p } else { hi - lo };
    core.stack_peak.fetch_max(peak, Ordering::Relaxed);
    core.stack_marks.fetch_add(1, Ordering::Release);
}

/// Наибольшая глубина стеков ядра по ЦП-ядрам в сети: (байт, размер стека, ЦП-ядро). Чужие
/// ЦП-ядра меряют себя сами по просьбе; ответа ждём не дольше 100 мс (не ответившее —
/// с прежним замером).
pub fn stack_peaks() -> (usize, usize, usize) {
    let me = current_index();
    let mut before = [0u64; MAX_CORES];
    for (i, c) in CORES.iter().enumerate() {
        if c.online.load(Ordering::Acquire) == 0 || c.stack().is_none() {
            continue;
        }
        before[i] = c.stack_marks.load(Ordering::Acquire);
        if Some(i) == me {
            measure_stack(0);
        } else {
            crate::ipi::post(i, crate::ipi::Work::StackMark, 0);
        }
    }
    let deadline = arch::counter() + arch::counter_freq() / 10;
    let mut best = (0, 0, 0);
    for (i, c) in CORES.iter().enumerate() {
        let Some((lo, hi)) = c.stack().filter(|_| c.online.load(Ordering::Acquire) != 0) else {
            continue;
        };
        while c.stack_marks.load(Ordering::Acquire) == before[i] && arch::counter() < deadline {
            core::hint::spin_loop();
        }
        let peak = c.stack_peak.load(Ordering::Relaxed);
        if peak >= best.0 {
            best = (peak, hi - lo, i);
        }
    }
    best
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
    pub timers: CoreLocal<timer::Timers>,
    pub sched: CoreLocal<sched::CoreSched>,
    pub cleanup: CoreLocal<crate::process::cleanup::Queue>,
}

/// Кадры CoreData до публикации принадлежат BSP. При отказе
/// выделения или отображения стека они возвращаются вместе с блоком.
pub struct ReservedData {
    index: usize,
    core: &'static PerCore,
    memory: frames::Block,
    address: usize,
}

pub fn reserve_data(index: usize) -> Result<ReservedData, &'static str> {
    let core = get(index).ok_or("нет такого ЦП-ядра")?;
    if core.data.load(Ordering::Acquire) != 0 {
        return Err("данные ЦП-ядра уже установлены");
    }
    let memory = frames::Block::for_bytes(core::mem::size_of::<CoreData>())
        .ok_or("нет памяти под данные ЦП-ядра")?;
    let address = mm::phys_to_virt(memory.pa() as usize);
    Ok(ReservedData {
        index,
        core,
        memory,
        address,
    })
}

impl ReservedData {
    /// Только после успешного отображения стека. Право публикации
    /// передаётся по значению и используется ровно один раз.
    pub fn install(self) {
        let Self {
            index,
            core,
            memory,
            address,
        } = self;
        assert!(core.data.load(Ordering::Acquire) == 0);
        let ptr = address as *mut CoreData;
        // SAFETY: BSP единолично владеет выровненным блоком в линейном
        // отображении. Размер проверен при резервировании. До Release
        // адрес никому не доступен, после публикации блок не возвращается.
        unsafe {
            ptr.write(CoreData {
                timers: CoreLocal::new(index, timer::Timers::new()),
                sched: CoreLocal::new(index, sched::CoreSched::new(core)),
                cleanup: CoreLocal::new(index, crate::process::cleanup::Queue::new()),
            })
        };
        core::mem::forget(memory);
        core.data.store(address, Ordering::Release);
    }
}

/// `CoreData` ЦП-ядра `index`, если уже выделены.
#[inline]
pub fn data_of(index: usize) -> Option<&'static CoreData> {
    let addr = get(index)?.data.load(Ordering::Acquire);
    // SAFETY: адрес записан ReservedData::install после полной инициализации блока; блок не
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
