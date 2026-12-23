// SPDX-License-Identifier: Apache-2.0
//! Память ядра (раздел 7, веха M1.1): физическая карта, таблицы страниц, MMU,
//! ядро в верхней половине VA, KASLR и W^X.
//!
//! [`switch`] при выключенном MMU строит карту и таблицы — тождественные (TTBR0)
//! и ядерные (TTBR1) — и включает MMU. Продолжение по VA применяет релокации со
//! сдвигом KASLR и зовёт [`finish_switch`]: .rodata становится только для чтения,
//! TTBR0 отключается.

mod kaslr;
mod store;

use aid_fdt::Fdt;
use aid_hwgraph::{Feature, FeatureSet, IdRegs};
use aid_mm::layout::{self, IMAGE_BASE, MMIO_BASE, MMIO_SIZE};
use aid_mm::physmap::{align_down, checked_align_up};
use aid_mm::{Attrs, Granule, MapError, Mapper, MemType, Range, RangeSet};

pub use kaslr::Source as KaslrSource;
pub(crate) use store::FrameStore;
use store::PhysStore;

use crate::arch::{self, MmuRegs};
use crate::lock::SpinLock;
use crate::racy::{InitCell, RacyCell};
use crate::{EarlyBoot, bootargs, kprintln};

/// Состояние памяти ядра.
pub struct MmState {
    pub granule: Granule,
    pub va_bits: u32,
    /// Неизменяемые параметры адресации, включая оба корня.
    regs: MmuRegs,
    pub ram: RangeSet,
    setup: SpinLock<Setup>,
    /// VA = PA + linear_offset в линейном отображении.
    pub linear_offset: u64,
    pub kva_base: usize,
    /// Физический адрес образа.
    pub phys_base: usize,
    pub kaslr_offset: usize,
    pub kaslr: KaslrSource,
    pub uart_va: usize,
    /// Окно буфера журнала ядра (`aid.log=esp`); 0 — буфера нет.
    pub memlog_va: usize,
    /// Кадровый буфер (ADR 046) в окне ядра; 0 — нет.
    pub fb_va: usize,
    /// MMU включался рано, тождественной картой (ADR 050).
    pub early: bool,
}

/// Только данные построения карты меняются после switch. IRQ-маскирующая
/// блокировка впервые берётся уже при работающей MMU. Владельцам корней
/// таблиц на других ЦП-ядрах не требуется доступ к этим полям.
struct Setup {
    phase: Phase,
    mapper: Option<Mapper>,
    free: RangeSet,
    mmio_next: u64,
    tables: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Relocation,
    Protected,
    Devices,
    Stacks,
    Sealed,
}

static MM: InitCell<MmState> = InitCell::new();

pub fn state() -> &'static MmState {
    try_state().expect("память ещё не настроена")
}

/// Состояние памяти, если уже настроено (аварийная сводка — и до этого).
pub fn try_state() -> Option<&'static MmState> {
    MM.get()
}

impl MmState {
    /// Снимок для сводки. Печать идёт после освобождения блокировки.
    pub fn setup_stats(&self) -> (u64, usize, u64) {
        let s = self.setup.lock();
        (s.free.total(), s.tables, s.mmio_next)
    }

    /// Передача свободных диапазонов аллокатору после защиты .rodata.
    pub fn take_free(&self) -> RangeSet {
        let mut setup = self.setup.lock();
        assert!(
            setup.phase == Phase::Protected,
            "повторная или ранняя передача кадров"
        );
        setup.phase = Phase::Devices;
        core::mem::take(&mut setup.free)
    }

    pub fn roots(&self) -> (u64, u64) {
        (self.regs.ttbr0, self.regs.ttbr1)
    }
}

/// Физический адрес → VA в линейном отображении (после включения MMU).
pub fn phys_to_virt(pa: usize) -> usize {
    (pa as u64).wrapping_add(state().linear_offset) as usize
}

fn check(result: Result<(), MapError>, what: &str) {
    if let Err(e) = result {
        panic!("таблицы страниц ({what}): {e:?}");
    }
}

fn add(set: &mut RangeSet, r: Range) {
    if set.add(r).is_err() {
        panic!("слишком много диапазонов физической памяти");
    }
}

fn range(start: u64, size: u64) -> Range {
    Range::new(start, size).unwrap_or(Range::EMPTY)
}

/// 16K, если её поддерживают все ЦП-ядра, иначе 4K (раздел 7.5); `aid.granule` — явный выбор.
fn choose_granule(system: FeatureSet) -> Granule {
    let supported = |g: Granule| {
        system.contains(match g {
            Granule::K4 => Feature::Gran4K,
            Granule::K16 => Feature::Gran16K,
        })
    };
    let default = if supported(Granule::K16) {
        Granule::K16
    } else if supported(Granule::K4) {
        Granule::K4
    } else {
        panic!("ни 4K, ни 16K не поддерживаются всеми ЦП-ядрами");
    };
    match bootargs::granule() {
        Some(g) if supported(g) => g,
        Some(g) => {
            kprintln!(
                "Предупреждение: гранулу {} поддерживают не все ЦП-ядра, беру {}",
                g.name(),
                default.name()
            );
            default
        }
        None => default,
    }
}

/// Предел физических адресов ЦП-ядра (ID_AA64MMFR0.PARange, не выше 48 бит — как IPS в TCR).
fn pa_limit(mmfr0: u64) -> u64 {
    const BITS: [u32; 6] = [32, 36, 40, 42, 44, 48];
    1u64 << BITS[(mmfr0 & 0xf).min(5) as usize]
}

/// TCR: обе половины WB-кэшируемые и inner shareable, PA по возможностям ЦП-ядра
/// (не больше 48 бит — 52-битные дескрипторы LPA2 пока не используются).
fn tcr_value(g: Granule, va_bits: u32, boot: &IdRegs, system: FeatureSet) -> u64 {
    const WBWA: u64 = 0b01;
    const INNER: u64 = 0b11;
    let tsz = u64::from(64 - va_bits);
    let ips = (boot.mmfr0 & 0xf).min(5);
    let asid16 = u64::from(system.contains(Feature::Asid16));
    tsz | (WBWA << 8)
        | (WBWA << 10)
        | (INNER << 12)
        | g.tcr_tg0()
        | (tsz << 16)
        | (WBWA << 24)
        | (WBWA << 26)
        | (INNER << 28)
        | g.tcr_tg1()
        | (ips << 32)
        | (asid16 << 36)
}

/// Физическая карта: ОЗУ (выровненная внутрь до гранулы, не выше предела PA ЦП-ядра) и свободное
/// — минус образ, DTB, резервы прошивки, пакет, BootInfo, журнал и кадровый буфер.
fn phys_layout(boot: &EarlyBoot, fdt: &Fdt<'_>, gsize: u64) -> (RangeSet, RangeSet) {
    // ОЗУ выше предела PA ЦП-ядра отбрасывается: адрес обрезался бы маской дескриптора до чужой
    // памяти (MDI-09).
    let limit = pa_limit(arch::read_id_regs().mmfr0);
    let mut ram = RangeSet::new();
    let mut beyond = 0u64;
    for &(base, size) in boot.platform.memory() {
        let r = range(base, size);
        let fit = Range {
            start: r.start.min(limit),
            end: r.end.min(limit),
        };
        beyond = beyond.saturating_add(r.size() - fit.size());
        add(&mut ram, fit.align_inward(gsize));
    }
    if beyond != 0 {
        kprintln!(
            "Память выше предела физических адресов ЦП-ядра ({limit:#x}) отброшена: {beyond:#x} байт"
        );
    }
    let [(text, _), _, (_, image_end)] = arch::image_sections();
    let mut reserved = RangeSet::new();
    add(
        &mut reserved,
        Range {
            start: text as u64,
            end: image_end as u64,
        },
    );
    add(
        &mut reserved,
        range(boot.dtb as u64, fdt.total_size() as u64),
    );
    for (addr, size) in fdt.mem_reservations() {
        add(&mut reserved, range(addr, size));
    }
    // Загрузочный пакет живёт, пока работает ядро: из него запускаются программы.
    if let Some((start, end)) = boot.platform.initrd {
        add(&mut reserved, range(start, end - start));
    }
    // Блок BootInfo (путь UEFI): в нём копия DTB и параметры ядра.
    if let Some((start, size)) = boot.handoff {
        add(&mut reserved, range(start, size));
    }
    // Буфер журнала ядра (`aid.log=esp`): в карте UEFI он «резерв», но и свободным его не
    // отдавать, если загрузчик пометил иначе.
    if let Some((start, size)) = boot.platform.memlog {
        add(&mut reserved, range(start, size));
    }
    // Кадровый буфер GOP: в карте UEFI он резерв или MMIO, но и в свободной ОЗУ (ramfb) не
    // отдавать — экран показывал бы чужие страницы, а консоль портила бы их.
    if let Some(fb) = boot.platform.fb {
        add(&mut reserved, range(fb.base, fb.size));
    }
    if let Some(node) = fdt.find_node("/reserved-memory") {
        for child in node.children() {
            for (addr, size) in child.reg() {
                add(&mut reserved, range(addr, size));
            }
        }
    }
    let mut free = ram.clone();
    for r in reserved.as_slice() {
        if free.remove(r.align_outward(gsize)).is_err() {
            panic!("слишком много диапазонов физической памяти");
        }
    }
    (ram, free)
}

/// Тождественная карта до MMU, общая для ранней (`early_on`) и обычной (`switch`): образ
/// (код RX, .rodata и данные RW), UART, журнал и кадровый буфер (Device). С `whole_ram` — ещё вся
/// ОЗУ (RW+XN; без журнала и кадрового буфера — они Device) и DTB, BootInfo и пакет вне её (только
/// чтение): по ней ранний этап идёт с кэшами. UART не отобразился — печать в него выключается,
/// кадровый буфер — консоль без экрана.
fn identity_map(
    boot: &EarlyBoot,
    fdt: &Fdt<'_>,
    idmap: &Mapper,
    store: &mut PhysStore<'_>,
    ram: &RangeSet,
    whole_ram: bool,
) {
    let gsize = idmap.granule.size();
    let [(text, rodata), (_, data), (_, image_end)] = arch::image_sections();
    let parts = [
        (text, rodata, Attrs::TEXT),
        (rodata, data, Attrs::DATA),
        (data, image_end, Attrs::DATA),
    ];
    for (start, end, attrs) in parts {
        let size = (end - start) as u64;
        check(
            idmap.map(store, start as u64, start as u64, size, attrs),
            "тождественное",
        );
    }
    if whole_ram {
        let image = Range {
            start: text as u64,
            end: image_end as u64,
        }
        .align_outward(gsize);
        // ОЗУ — без образа (он выше, со своими правами), журнала и кадрового буфера (ниже, Device):
        // отображения не пересекаются.
        let mut plain = ram.clone();
        let mut cut = |r: Range| {
            if plain.remove(r.align_outward(gsize)).is_err() {
                panic!("слишком много диапазонов физической памяти");
            }
        };
        cut(image);
        if let Some((start, size)) = boot.platform.memlog {
            cut(range(start, size));
        }
        if let Some(fb) = boot.platform.fb {
            cut(range(fb.base, fb.bytes()));
        }
        for piece in plain.as_slice() {
            check(
                idmap.map(store, piece.start, piece.start, piece.size(), Attrs::DATA),
                "тождественное ОЗУ",
            );
        }
        // То, что читается до TTBR1, но лежит вне ОЗУ из карты (у прошивки — резерв): только
        // непокрытые куски, иначе отображение пересеклось бы.
        let mut extra = RangeSet::new();
        add(&mut extra, range(boot.dtb as u64, fdt.total_size() as u64).align_outward(gsize));
        if let Some((start, size)) = boot.handoff {
            add(&mut extra, range(start, size).align_outward(gsize));
        }
        if let Some((start, end)) = boot.platform.initrd {
            add(&mut extra, range(start, end - start).align_outward(gsize));
        }
        for r in ram.as_slice() {
            let _ = extra.remove(*r);
        }
        let _ = extra.remove(image);
        for r in extra.as_slice() {
            check(
                idmap.map(store, r.start, r.start, r.size(), Attrs::RODATA),
                "тождественное: DTB и BootInfo",
            );
        }
    }
    if let Some(uart) = boot.platform.uart {
        let page = align_down(uart, gsize);
        if idmap.map(store, page, page, gsize, Attrs::DEVICE).is_err() {
            crate::console::init_pl011(0);
        }
    }
    if let Some((base, size)) = boot.platform.memlog {
        let page = align_down(base, gsize);
        let len = checked_align_up(base + size, gsize).map_or(0, |end| end - page);
        if len != 0 {
            check(
                idmap.map(store, page, page, len, Attrs::DEVICE),
                "журнал тождественно",
            );
        }
    }
    if let Some(fb) = boot.platform.fb {
        let page = align_down(fb.base, gsize);
        let len = checked_align_up(fb.base + fb.bytes(), gsize).map_or(0, |end| end - page);
        if len == 0 || idmap.map(store, page, page, len, Attrs::DEVICE).is_err() {
            crate::console::move_fb(0);
        }
    }
}

/// Ранняя тождественная карта (ADR 050), отданная `switch`.
struct Early {
    idmap: Mapper,
    ram: RangeSet,
    free: RangeSet,
    store: store::StoreState,
}

static EARLY: RacyCell<Option<Early>> = RacyCell::new(None);

/// Бит TCR `EPD1`: обход TTBR1 запрещён.
const TCR_EPD1: u64 = 1 << 23;

/// Включить MMU рано, в начале `kmain` (ADR 050): тождественная карта TTBR0 с итоговыми гранулой,
/// MAIR и TCR (TTBR1 пока не обходится) — образ, вся ОЗУ, DTB, BootInfo, пакет, UART, журнал и
/// экран. Дальше сводка и построение таблиц ядра идут с кэшами (на Orange Pi 6 Plus без них —
/// минута), а `switch` достраивает TTBR1 и переходит на него, не выключая MMU. Карта не
/// сложилась — MMU не включается, `switch` работает по-старому.
pub fn early_on(boot: &EarlyBoot) {
    let granule = choose_granule(boot.system);
    let va_bits = granule.default_va_bits();
    // SAFETY: DTB разобран при входе и не менялся; MMU выключен — адрес физический.
    let Ok(fdt) = (unsafe { Fdt::from_raw(boot.dtb as *const u8) }) else {
        return;
    };
    let (ram, mut free) = phys_layout(boot, &fdt, granule.size());
    let [(text, _), _, (_, image_end)] = arch::image_sections();
    let mut store = PhysStore::new(&mut free, granule, 0, image_end as u64);
    let Ok(idmap) = Mapper::new(&mut store, granule, va_bits) else {
        return;
    };
    identity_map(boot, &fdt, &idmap, &mut store, &ram, true);
    let at = store.save();
    let (lo, hi) = (store.lo, store.hi);
    let boot_regs = arch::read_id_regs();
    let regs = MmuRegs {
        mair: aid_mm::pte::MAIR,
        tcr: tcr_value(granule, va_bits, &boot_regs, boot.system) | TCR_EPD1,
        ttbr0: idmap.root,
        ttbr1: 0,
        sctlr: arch::SCTLR_MMU_ON,
    };
    // Всё это писалось мимо кэша: возможные старые копии строк выбрасываем (как в `switch`).
    arch::dcache_invalidate(text, image_end);
    if lo < hi {
        arch::dcache_invalidate(lo as usize, hi as usize);
    }
    // SAFETY: карта отображает исполняемый код (RX), стек и данные образа, всю ОЗУ, DTB, BootInfo,
    // пакет, UART, журнал и экран — всё, к чему идёт доступ до `switch`; старые строки выброшены.
    unsafe { arch::mmu_on_here(&regs) };
    // SAFETY: единственная запись; работает одно ЦП-ядро.
    unsafe {
        *EARLY.get() = Some(Early {
            idmap,
            ram,
            free,
            store: at,
        })
    };
}

/// Построить карту и таблицы, включить MMU и перейти в `kmain_va` по VA. После `early_on` MMU уже
/// включён тождественной картой: таблицы строятся с кэшами, и остаётся подключить TTBR1.
pub fn switch(boot: &EarlyBoot) -> ! {
    // Только для передачи значения через смену стека BSP. До MMU
    // память может быть Device, поэтому CAS InitCell здесь ещё нельзя.
    static PENDING: RacyCell<Option<MmState>> = RacyCell::new(None);

    // Отдельный кадр освобождается до продолжения загрузки.
    #[inline(never)]
    fn publish() {
        // SAFETY: единственный вход отсюда — на BSP после установки
        // TTBR1. Запись ниже закончена, ссылок на PENDING не выдавали.
        let state = unsafe { (*PENDING.get()).take() }.expect("нет карты BSP");
        assert!(MM.set(state).is_ok(), "повторная публикация карты BSP");
    }

    extern "C" fn enter_va(_: usize) -> ! {
        publish();
        crate::kmain_va()
    }

    let cont: extern "C" fn(usize) -> ! = enter_va;
    let granule = choose_granule(boot.system);
    let gsize = granule.size();
    let va_bits = granule.default_va_bits();
    // SAFETY: DTB разобран при входе и не менялся; до TTBR1 адрес физический (MMU выключен или
    // тождественная карта).
    let fdt = match unsafe { Fdt::from_raw(boot.dtb as *const u8) } {
        Ok(f) => f,
        Err(e) => panic!("DTB: {e}"),
    };
    // SAFETY: ранняя карта записана в `early_on` на этом же ЦП-ядре, других нет.
    let early = unsafe { (*EARLY.get()).take() };
    let early_on = early.is_some();
    let [(text, rodata), (_, data), (_, image_end)] = arch::image_sections();
    let (ram, mut free, early_idmap, at) = match early {
        Some(e) => (e.ram, e.free, Some(e.idmap), Some(e.store)),
        None => {
            let (ram, free) = phys_layout(boot, &fdt, gsize);
            (ram, free, None, None)
        }
    };

    // KASLR: образ по случайному адресу в окне, кратном 2 МиБ.
    let (seed, kaslr) = kaslr::seed(&fdt, boot.system, boot.loader_seed);
    let offset = match kaslr {
        KaslrSource::Off => 0,
        _ => layout::kaslr_offset(seed, (image_end - text) as u64) as usize,
    };
    let kva_base = IMAGE_BASE as usize + offset;
    let va_of = |p: usize| p - text + kva_base;

    // Таблицы страниц — сразу за образом (после ранней карты — дальше неё).
    let linear_base = ram
        .as_slice()
        .first()
        .map_or(0, |r| align_down(r.start, 1 << 30));
    let linear_offset = layout::linear_offset(linear_base);
    let mut store = match at {
        Some(at) => PhysStore::resume(&mut free, granule, 0, at),
        None => PhysStore::new(&mut free, granule, 0, image_end as u64),
    };
    let kernel =
        Mapper::new(&mut store, granule, va_bits).unwrap_or_else(|e| panic!("TTBR1: {e:?}"));
    let idmap = match early_idmap {
        Some(m) => m,
        None => {
            let m = Mapper::new(&mut store, granule, va_bits)
                .unwrap_or_else(|e| panic!("TTBR0: {e:?}"));
            identity_map(boot, &fdt, &m, &mut store, &ram, false);
            m
        }
    };
    // .rodata пока на запись: после включения MMU по ней ещё пройдут релокации. Защитная
    // половина под загрузочным стеком в таблицы ядра не попадает (ADR 039): запись в неё —
    // отказ, а не порча соседних данных.
    let (guard_lo, guard_hi) = arch::boot_guard();
    let parts = [
        (text, rodata, Attrs::TEXT),
        (rodata, data, Attrs::DATA),
        (data, guard_lo, Attrs::DATA),
        (guard_hi, image_end, Attrs::DATA),
    ];
    for (start, end, attrs) in parts {
        let size = (end - start) as u64;
        check(
            kernel.map(&mut store, va_of(start) as u64, start as u64, size, attrs),
            "образ",
        );
    }
    // Линейное отображение: ОЗУ RW+XN, физическая копия кода и .rodata ядра — только чтение.
    let ro = Range {
        start: text as u64,
        end: data as u64,
    };
    for r in ram.as_slice() {
        let pieces = [
            (
                Range {
                    start: r.start,
                    end: r.end.min(ro.start),
                },
                Attrs::DATA,
            ),
            (
                Range {
                    start: r.start.max(ro.start),
                    end: r.end.min(ro.end),
                },
                Attrs::RODATA,
            ),
            (
                Range {
                    start: r.start.max(ro.end),
                    end: r.end,
                },
                Attrs::DATA,
            ),
        ];
        for (piece, attrs) in pieces {
            if !piece.is_empty() {
                let va = piece.start.wrapping_add(linear_offset);
                check(
                    kernel.map(&mut store, va, piece.start, piece.size(), attrs),
                    "линейное",
                );
            }
        }
    }
    // Консоль: окно MMIO ядра (тождественно — в `identity_map`, чтобы печать работала и во время
    // перехода).
    let mut mmio_next = MMIO_BASE;
    let mut uart_va = 0;
    // UART вне досягаемости (адрес из DT выше предела) — без него, а не отказ загрузки: журнал
    // в ОЗУ и экран остаются; печать в него выключается сразу, до смены таблиц.
    if let Some(uart) = boot.platform.uart {
        let page = align_down(uart, gsize);
        let va = mmio_next;
        if kernel.map(&mut store, va, page, gsize, Attrs::DEVICE).is_ok() {
            mmio_next += gsize;
            uart_va = (va + (uart - page)) as usize;
        } else {
            crate::console::init_pl011(0);
        }
    }
    // Буфер журнала (путь UEFI, `aid.log=esp`) — окном ядра мимо кэша: перезагрузка не обязана
    // сбросить кэш в ОЗУ, а журнал должен её пережить.
    let mut memlog_va = 0;
    if let Some((base, size)) = boot.platform.memlog {
        let page = align_down(base, gsize);
        let len = checked_align_up(base + size, gsize).map_or(0, |end| end - page);
        if len != 0 && mmio_next + len <= MMIO_BASE + MMIO_SIZE {
            check(
                kernel.map(&mut store, mmio_next, page, len, Attrs::DEVICE),
                "журнал",
            );
            memlog_va = (mmio_next + (base - page)) as usize;
            mmio_next += len;
        }
    }
    // Кадровый буфер — окном ядра с объединением записей (Normal-NC, как writecombine в Linux;
    // тождественное отображение (Device) к тому времени снято). Отображается кадр (`bytes`), а не
    // весь буфер. Экран вспомогательный: не отобразился — консоль без него.
    let mut fb_va = 0;
    if let Some(fb) = boot.platform.fb {
        let page = align_down(fb.base, gsize);
        let len = checked_align_up(fb.base + fb.bytes(), gsize).map_or(0, |end| end - page);
        let fits = len != 0 && mmio_next + len <= MMIO_BASE + MMIO_SIZE;
        let nc = Attrs {
            mem: MemType::NormalNc,
            ..Attrs::DEVICE
        };
        if fits && kernel.map(&mut store, mmio_next, page, len, nc).is_ok() {
            fb_va = (mmio_next + (fb.base - page)) as usize;
            mmio_next += len;
        } else {
            crate::console::move_fb(0);
        }
    }
    let (lo, hi, tables) = (store.lo, store.hi, store.count);

    let boot_regs = arch::read_id_regs();
    let regs = MmuRegs {
        mair: aid_mm::pte::MAIR,
        tcr: tcr_value(granule, va_bits, &boot_regs, boot.system),
        ttbr0: idmap.root,
        ttbr1: kernel.root,
        sctlr: arch::SCTLR_MMU_ON,
    };
    // SAFETY: единственная запись до TTBR1; работает одно ЦП-ядро.
    unsafe {
        *PENDING.get() = Some(MmState {
            granule,
            va_bits,
            regs,
            ram,
            setup: SpinLock::ranked(
                crate::lock::rank::KERNEL_MAP,
                Setup {
                    phase: Phase::Relocation,
                    mapper: Some(kernel),
                    free,
                    mmio_next,
                    tables,
                },
            ),
            linear_offset,
            kva_base,
            phys_base: text,
            kaslr_offset: offset,
            kaslr,
            uart_va,
            memlog_va,
            fb_va,
            early: early_on,
        })
    };

    let (_, stack_top) = arch::boot_stack();
    if early_on {
        // Таблицы и данные писались через кэш — он согласован; выбрасывать строки нельзя.
        // SAFETY: TTBR0 — ранняя тождественная карта, по которой идёт код; TTBR1 — образ по
        // kva_base вместе со стеком и продолжением; MAIR и гранула — те же.
        unsafe { arch::mmu_ttbr1(&regs, va_of(cont as usize), va_of(stack_top), 0) }
    }
    // Всё это писалось мимо кэша: возможные старые копии строк выбрасываем.
    arch::dcache_invalidate(text, image_end);
    if lo < hi {
        arch::dcache_invalidate(lo as usize, hi as usize);
    }
    // SAFETY: TTBR0 тождественно отображает образ (а значит, и aid_mmu_on),
    // TTBR1 — образ по kva_base вместе со стеком и продолжением.
    unsafe { arch::mmu_on(&regs, va_of(cont as usize), va_of(stack_top), 0) }
}

/// Отобразить регистры устройства в окно MMIO (Device-nGnRE, XN); VA адреса `pa`.
/// Новые таблицы берутся из аллокатора кадров — звать после `frames::init`.
pub fn ioremap(pa: u64, size: u64) -> Option<usize> {
    let mm = state();
    let mut setup = mm.setup.lock();
    if setup.phase != Phase::Devices {
        return None;
    }
    let (va, phys) = layout::mmio_range(
        mm.granule,
        setup.mmio_next,
        pa,
        size,
        pa_limit((mm.regs.tcr >> 32) & 7),
    )?;
    // При нехватке кадров часть записей уже могла появиться. Повторно этот VA не выдаём.
    setup.mmio_next = va + phys.size();
    let mut store = FrameStore::new(mm.granule, mm.linear_offset);
    let mapped = setup
        .mapper
        .as_ref()?
        .map(&mut store, va, phys.start, phys.size(), Attrs::DEVICE);
    setup.tables += store.count;
    mapped.ok()?;
    // Запись было «пусто → отображено»: TLB чистить не нужно, нужна видимость для обхода таблиц.
    arch::mapping_barrier();
    Some((va + (pa - phys.start)) as usize)
}

/// Уникальный владелец построителя TTBR1 на этапе подготовки стеков.
/// Значение не Copy и не Clone. После seal возможности изменять карту нет.
#[must_use]
pub struct StackBuilder {
    mapper: Mapper,
    regs: MmuRegs,
    tables: usize,
    linear_offset: u64,
    image_delta: usize,
}

/// Только числа для кода запуска. Дескриптор Mapper здесь недоступен.
#[derive(Clone, Copy)]
pub struct CpuEntry {
    pub regs: MmuRegs,
    image_delta: usize,
}

impl CpuEntry {
    pub fn image_phys(self, va: usize) -> usize {
        va.wrapping_sub(self.image_delta)
    }
}

/// Все окна устройств должны быть назначены до перехода к стекам.
/// Взять Mapper можно ровно один раз, до первого CPU_ON этапа S9.
pub fn begin_stacks() -> StackBuilder {
    let mm = state();
    let mut setup = mm.setup.lock();
    assert!(
        setup.phase == Phase::Devices,
        "неверная фаза подготовки стеков"
    );
    let mapper = setup.mapper.take().expect("нет построителя TTBR1");
    setup.phase = Phase::Stacks;
    StackBuilder {
        mapper,
        regs: mm.regs,
        tables: setup.tables,
        linear_offset: mm.linear_offset,
        image_delta: mm.kva_base.wrapping_sub(mm.phys_base),
    }
}

impl StackBuilder {
    pub fn linear_offset(&self) -> u64 {
        self.linear_offset
    }

    pub fn tables(&self) -> usize {
        self.tables
    }

    /// Отказ после резервирования таблиц проверяет возврат всех
    /// промежуточных кадров до первой записи в TTBR1.
    pub fn map_stack(&mut self, index: usize, pa: u64, abort: bool) -> Option<(usize, usize)> {
        let mut store = FrameStore::new(self.mapper.granule, self.linear_offset);
        let pending = aid_mm::stack::prepare(&self.mapper, &mut store, index, pa).ok()?;
        if abort {
            let reserved = pending.tables();
            drop(pending);
            kprintln!(
                "@aid:smp-tables index={index} reserved={reserved} kept={}",
                store.count
            );
            assert_eq!(store.count, 0, "не все таблицы стека возвращены");
            return None;
        }
        let (lo, hi) = pending.commit();
        self.tables += store.count;
        arch::mapping_barrier();
        Some((lo as usize, hi as usize))
    }

    /// Чтение настоящего дерева после завершения или отката операции.
    pub fn slot(&self, index: usize, pa: Option<u64>) -> bool {
        let store = FrameStore::new(self.mapper.granule, self.linear_offset);
        aid_mm::stack::matches_slot(&self.mapper, &store, index, pa)
    }

    pub fn seal(self) -> CpuEntry {
        let mut setup = state().setup.lock();
        assert!(setup.phase == Phase::Stacks && setup.mapper.is_none());
        setup.tables = self.tables;
        arch::mapping_barrier();
        setup.phase = Phase::Sealed;
        CpuEntry {
            regs: self.regs,
            image_delta: self.image_delta,
        }
    }
}

pub fn sealed() -> bool {
    state().setup.lock().phase == Phase::Sealed
}

/// Продолжение по VA после повторной релокации: .rodata — только чтение,
/// тождественное отображение загрузочному ЦП-ядру больше не нужно.
pub fn finish_switch() {
    let mm = state();
    let mut setup = mm.setup.lock();
    assert!(
        setup.phase == Phase::Relocation,
        "повторное завершение релокации"
    );
    let [_, (rodata, data), _] = arch::image_sections();
    let Setup { mapper, free, .. } = &mut *setup;
    let mut store = PhysStore::new(free, mm.granule, mm.linear_offset, 0);
    let size = (data - rodata) as u64;
    check(
        mapper.as_ref().expect("нет построителя TTBR1").protect(
            &mut store,
            rodata as u64,
            size,
            Attrs::RODATA,
        ),
        ".rodata",
    );
    setup.tables += store.count;
    arch::tlb_flush_all();
    arch::disable_ttbr0();
    setup.phase = Phase::Protected;
}
