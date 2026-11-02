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
use crate::racy::RacyCell;
use crate::{BootState, bootargs, kprintln};

/// Состояние памяти ядра.
pub struct MmState {
    pub granule: Granule,
    pub va_bits: u32,
    /// Таблицы TTBR1: образ, линейное отображение, MMIO.
    pub kernel: Mapper,
    /// Тождественные таблицы для включения MMU (понадобятся вторичным ЦП-ядрам).
    pub idmap: Mapper,
    pub ram: RangeSet,
    pub free: RangeSet,
    /// VA = PA + linear_offset в линейном отображении.
    pub linear_offset: u64,
    pub kva_base: usize,
    /// Физический адрес образа.
    pub phys_base: usize,
    pub kaslr_offset: usize,
    /// Регистры, с которыми включался MMU (TCR — с TTBR0): их же берут вторичные ЦП-ядра.
    pub mair: u64,
    pub tcr: u64,
    pub kaslr: KaslrSource,
    pub uart_va: usize,
    /// Окно буфера журнала ядра (`aid.log=esp`); 0 — буфера нет.
    pub memlog_va: usize,
    /// Кадровый буфер (ADR 046) в окне ядра; 0 — нет.
    pub fb_va: usize,
    pub mmio_next: u64,
    pub tables: usize,
}

static MM: RacyCell<Option<MmState>> = RacyCell::new(None);

pub fn state() -> &'static MmState {
    // SAFETY: MM пишет switch до включения MMU, дальше его правит только
    // загрузочное ЦП-ядро (finish_switch), остальные — читают.
    match unsafe { (*MM.get()).as_ref() } {
        Some(mm) => mm,
        None => panic!("память ещё не настроена"),
    }
}

pub fn state_mut() -> &'static mut MmState {
    // SAFETY: см. state(); зовётся только на загрузочном ЦП-ядре.
    match unsafe { (*MM.get()).as_mut() } {
        Some(mm) => mm,
        None => panic!("память ещё не настроена"),
    }
}

/// VA внутри образа ядра → физический адрес (для PSCI CPU_ON и данных ЦП-ядер без MMU).
pub fn image_phys(va: usize) -> usize {
    let mm = state();
    va - mm.kva_base + mm.phys_base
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

/// Построить карту и таблицы, включить MMU и перейти в `cont` по VA.
pub fn switch(boot: &BootState, cont: extern "C" fn(usize) -> !) -> ! {
    let granule = choose_granule(boot.system);
    let gsize = granule.size();
    let va_bits = granule.default_va_bits();
    // SAFETY: DTB разобран при входе и не менялся; MMU выключен — адрес физический.
    let fdt = match unsafe { Fdt::from_raw(boot.dtb as *const u8) } {
        Ok(f) => f,
        Err(e) => panic!("DTB: {e}"),
    };

    // Физическая карта: ОЗУ минус образ, DTB и резервы прошивки. ОЗУ выше предела PA ЦП-ядра
    // отбрасывается: адрес обрезался бы маской дескриптора до чужой памяти (MDI-09).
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
    let [(text, rodata), (_, data), (_, image_end)] = arch::image_sections();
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

    // KASLR: образ по случайному адресу в окне, кратном 2 МиБ.
    let (seed, kaslr) = kaslr::seed(&fdt, boot.system, boot.loader_seed);
    let offset = match kaslr {
        KaslrSource::Off => 0,
        _ => layout::kaslr_offset(seed, (image_end - text) as u64) as usize,
    };
    let kva_base = IMAGE_BASE as usize + offset;
    let va_of = |p: usize| p - text + kva_base;

    // Таблицы страниц — сразу за образом.
    let linear_base = ram
        .as_slice()
        .first()
        .map_or(0, |r| align_down(r.start, 1 << 30));
    let linear_offset = layout::linear_offset(linear_base);
    let mut store = PhysStore::new(&mut free, granule, 0, image_end as u64);
    let kernel =
        Mapper::new(&mut store, granule, va_bits).unwrap_or_else(|e| panic!("TTBR1: {e:?}"));
    let idmap =
        Mapper::new(&mut store, granule, va_bits).unwrap_or_else(|e| panic!("TTBR0: {e:?}"));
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
    let parts = [
        (text, rodata, Attrs::TEXT),
        (rodata, data, Attrs::DATA),
        (data, image_end, Attrs::DATA),
    ];
    for (start, end, attrs) in parts {
        let size = (end - start) as u64;
        check(
            idmap.map(&mut store, start as u64, start as u64, size, attrs),
            "тождественное",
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
    // Консоль: окно MMIO ядра и тождественно — чтобы печать работала и во время перехода.
    let mut mmio_next = MMIO_BASE;
    let mut uart_va = 0;
    // UART вне досягаемости (адрес из DT выше предела) — без него, а не отказ загрузки: журнал
    // в ОЗУ и экран остаются; печать в него выключается сразу, до смены таблиц.
    if let Some(uart) = boot.platform.uart {
        let page = align_down(uart, gsize);
        let va = mmio_next;
        let in_kernel = kernel.map(&mut store, va, page, gsize, Attrs::DEVICE).is_ok();
        if in_kernel {
            // Окно занято, даже если тождественно не вышло: следующие отображения — дальше.
            mmio_next += gsize;
        }
        if in_kernel && idmap.map(&mut store, page, page, gsize, Attrs::DEVICE).is_ok() {
            uart_va = (va + (uart - page)) as usize;
        } else {
            crate::console::init_pl011(0);
        }
    }
    // Буфер журнала (путь UEFI, `aid.log=esp`) — тоже окном ядра и тождественно, мимо кэша:
    // перезагрузка не обязана сбросить кэш в ОЗУ, а журнал должен её пережить.
    let mut memlog_va = 0;
    if let Some((base, size)) = boot.platform.memlog {
        let page = align_down(base, gsize);
        let len = checked_align_up(base + size, gsize).map_or(0, |end| end - page);
        if len != 0 && mmio_next + len <= MMIO_BASE + MMIO_SIZE {
            check(
                kernel.map(&mut store, mmio_next, page, len, Attrs::DEVICE),
                "журнал",
            );
            check(
                idmap.map(&mut store, page, page, len, Attrs::DEVICE),
                "журнал тождественно",
            );
            memlog_va = (mmio_next + (base - page)) as usize;
            mmio_next += len;
        }
    }
    // Кадровый буфер — так же: тождественно (консоль пишет в него и до `kmain_va`, по
    // физическому адресу) как Device и окном ядра — с объединением записей (Normal-NC, как
    // writecombine в Linux; тождественное отображение к тому времени снято). Отображается кадр
    // (`bytes`), а не весь буфер. Экран вспомогательный: не отобразился — консоль без него, а
    // не отказ загрузки (тождественно не вышло — выключить сразу, до смены таблиц).
    let mut fb_va = 0;
    if let Some(fb) = boot.platform.fb {
        let page = align_down(fb.base, gsize);
        let len = checked_align_up(fb.base + fb.bytes(), gsize).map_or(0, |end| end - page);
        let fits = len != 0 && mmio_next + len <= MMIO_BASE + MMIO_SIZE;
        let nc = Attrs {
            mem: MemType::NormalNc,
            ..Attrs::DEVICE
        };
        if fits
            && idmap.map(&mut store, page, page, len, Attrs::DEVICE).is_ok()
            && kernel.map(&mut store, mmio_next, page, len, nc).is_ok()
        {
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
    // SAFETY: единственная запись до включения MMU; работает одно ЦП-ядро.
    unsafe {
        *MM.get() = Some(MmState {
            granule,
            va_bits,
            kernel,
            idmap,
            ram,
            free,
            linear_offset,
            kva_base,
            phys_base: text,
            kaslr_offset: offset,
            mair: regs.mair,
            tcr: regs.tcr,
            kaslr,
            uart_va,
            memlog_va,
            fb_va,
            mmio_next,
            tables,
        })
    };

    // Всё это писалось мимо кэша: возможные старые копии строк выбрасываем.
    arch::dcache_invalidate(text, image_end);
    if lo < hi {
        arch::dcache_invalidate(lo as usize, hi as usize);
    }
    let (_, stack_top) = arch::boot_stack();
    // SAFETY: TTBR0 тождественно отображает образ (а значит, и aid_mmu_on),
    // TTBR1 — образ по kva_base вместе со стеком и продолжением.
    unsafe { arch::mmu_on(&regs, va_of(cont as usize), va_of(stack_top), 0) }
}

/// Отобразить регистры устройства в окно MMIO (Device-nGnRE, XN); VA адреса `pa`.
/// Новые таблицы берутся из аллокатора кадров — звать после `frames::init`.
pub fn ioremap(pa: u64, size: u64) -> Option<usize> {
    let mm = state_mut();
    let g = mm.granule.size();
    let start = align_down(pa, g);
    let end = checked_align_up(pa.checked_add(size)?, g)?;
    // Крупное окно (окно памяти моста PCIe, ECAM) — блоками уровня 2: VA совпадает с PA по
    // модулю блока, иначе каждая страница — своя запись.
    let block = mm.granule.level_size(2);
    let va = if end - start >= block {
        checked_align_up(mm.mmio_next, block)?.checked_add(start % block)?
    } else {
        mm.mmio_next
    };
    if va.checked_add(end - start)? > MMIO_BASE + MMIO_SIZE {
        return None;
    }
    let mut store = FrameStore::new(mm.granule, mm.linear_offset);
    let mapped = mm
        .kernel
        .map(&mut store, va, start, end - start, Attrs::DEVICE);
    mm.tables += store.count;
    mapped.ok()?;
    mm.mmio_next = va + (end - start);
    // Запись было «пусто → отображено»: TLB чистить не нужно, нужна видимость для обхода таблиц.
    arch::mapping_barrier();
    Some((va + (pa - start)) as usize)
}

/// Отобразить стек ЦП-ядра `index` (кадры с `pa`, `STACK_SIZE` байт) в его слот окна стеков:
/// под ним — неотображённая защитная половина (ADR 039). Границы стека — в ответе. Звать
/// на загрузочном ЦП-ядре до запуска вторичных: таблицы ядра меняются без блокировки.
pub fn map_stack(index: usize, pa: u64) -> Option<(usize, usize)> {
    let mm = state_mut();
    let (lo, hi) = layout::stack_slot(index as u64);
    if hi > layout::STACKS_BASE + layout::STACKS_SIZE {
        return None;
    }
    let mut store = FrameStore::new(mm.granule, mm.linear_offset);
    let mapped = mm
        .kernel
        .map(&mut store, lo, pa, layout::STACK_SIZE, Attrs::DATA);
    mm.tables += store.count;
    mapped.ok()?;
    // Запись было «пусто → отображено»: TLB чистить не нужно, нужна видимость для обхода таблиц.
    arch::mapping_barrier();
    Some((lo as usize, hi as usize))
}

/// Продолжение по VA после повторной релокации: .rodata — только чтение,
/// тождественное отображение загрузочному ЦП-ядру больше не нужно.
pub fn finish_switch() {
    let mm = state_mut();
    let [_, (rodata, data), _] = arch::image_sections();
    let mut store = PhysStore::new(&mut mm.free, mm.granule, mm.linear_offset, 0);
    let size = (data - rodata) as u64;
    check(
        mm.kernel
            .protect(&mut store, rodata as u64, size, Attrs::RODATA),
        ".rodata",
    );
    mm.tables += store.count;
    arch::tlb_flush_all();
    arch::disable_ttbr0();
}
