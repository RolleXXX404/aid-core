// SPDX-License-Identifier: Apache-2.0
//! AID Nucleus — ядро ОС AID для AArch64 (ARMv8.0+).
//!
//! Путь загрузки: `boot.S` (заголовок arm64 Image, .bss, релокации, стек,
//! векторы) → [`aid_boot_main`] в EL входа: DT, консоль, опрос ЦП-ядер, выбор
//! режима H/K/E → [`kmain`] в EL ядра: сводка, таблицы страниц, включение MMU →
//! [`kmain_va`] по виртуальным адресам: релокации KASLR, W^X, самопроверки.
#![no_std]
#![no_main]

mod arch;
mod bootargs;
mod calib;
mod cap;
mod channel;
mod console;
mod dev;
mod diag;
mod dma;
mod excmsg;
mod frames;
mod handoff;
mod ipc;
mod ipi;
mod irq;
mod klog;
mod ktimer;
mod lock;
mod mm;
mod mmio;
mod nest;
mod notify;
mod panic;
mod pcie;
mod percore;
mod platform;
mod pool;
mod port;
mod process;
mod profile;
mod qrlog;
mod racy;
mod ring;
mod sched;
mod schedctx;
mod selftest;
mod sleep;
mod smmu;
mod smp;
mod summary;
mod thread;
mod timer;
mod trace;
mod user;
mod vm;
mod wait;
mod waitaddr;
mod watchdog;

use aid_fdt::Fdt;
use aid_hwgraph::{BootMode, FeatureSet, IsaLevel};

use crate::arch::psci;
use crate::platform::Platform;
use crate::racy::{InitCell, RacyCell};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Уровень ISA, под который собран образ: задаёт aidctl через `AID_ISA_LEVEL`.
pub const IMAGE_LEVEL: IsaLevel = level_from_env(option_env!("AID_ISA_LEVEL"));

const fn level_from_env(value: Option<&str>) -> IsaLevel {
    let Some(value) = value else {
        return IsaLevel::A0;
    };
    match value.as_bytes() {
        [b'a' | b'A', b'1'] => IsaLevel::A1,
        [b'a' | b'A', b'2'] => IsaLevel::A2,
        [b'a' | b'A', b'3'] => IsaLevel::A3,
        _ => IsaLevel::A0,
    }
}

/// Только загрузочное ЦП-ядро, от входа по физическим адресам до
/// перехода на TTBR1. Строки в platform ещё адресованы через TTBR0.
struct EarlyBoot {
    pub dtb: usize,
    /// Блок BootInfo (путь UEFI): физический диапазон — резерв.
    pub handoff: Option<(u64, u64)>,
    /// Зерно от загрузчика (`EFI_RNG_PROTOCOL`) для KASLR.
    pub loader_seed: Option<[u8; 32]>,
    pub base: usize,
    pub entry_el: u8,
    pub mode: BootMode,
    pub system: FeatureSet,
    pub best: IsaLevel,
    pub classes: usize,
    pub platform: Platform,
}

// До MMU недопустима даже попытка CAS в InitCell::set.
static BSP_EARLY: RacyCell<Option<EarlyBoot>> = RacyCell::new(None);

/// Общая часть загрузки. В ней нет физических ссылок на строки DTB
/// или BootInfo и нет зерна KASLR. После публикации запись невозможна.
pub struct BootState {
    pub mode: BootMode,
    pub platform: Platform,
}

static BOOT: InitCell<BootState> = InitCell::new();

fn boot_state() -> &'static BootState {
    BOOT.get().expect("состояние загрузки ещё не опубликовано")
}

/// Первая функция на Rust; зовётся из boot.S в EL входа. В `x0` — DTB (протокол arm64
/// Image) или блок BootInfo от `aid-boot` (путь UEFI, раздел 5.3).
#[unsafe(no_mangle)]
extern "C" fn aid_boot_main(x0: usize, load_delta: usize, entry_el: u64) -> ! {
    let entry = arch::counter();
    summary::mark_entry(entry);
    arch::set_load_delta(load_delta);
    let base = arch::image_base();
    // Испорченный BootInfo или путь UEFI без DT (только ACPI — позже): консоли ещё нет,
    // описания железа тоже — сообщить некуда.
    let Ok(handoff) = handoff::detect(x0) else {
        arch::halt();
    };
    // Буфер журнала (`aid.log=esp`) — сразу, до разбора DT: паника в нём тоже попадёт в
    // журнал. MMU выключен, адрес физический.
    if let Some((base, size)) = handoff.info.as_ref().and_then(|i| i.log()) {
        console::init_memlog(base as usize, memlog_room(size));
    }
    // Кадровый буфер GOP (ADR 046) — тоже сразу: журнал виден на экране и без UART.
    if let Some(fb) = handoff.info.as_ref().and_then(|i| i.framebuffer()) {
        console::init_fb(&fb);
    }
    // Без DT ядро не знает ни UART, ни PSCI: сказать можно только в журнал и на экран.
    let dtb = handoff.dtb;
    if dtb == 0 {
        kprintln!("AID: в BootInfo нет DT — ядро остановлено");
        arch::halt();
    }
    // SAFETY: адрес DTB — из x0 или из BootInfo; MMU выключен, блоб неизменен.
    let Ok(fdt) = (unsafe { Fdt::from_raw(dtb as *const u8) }) else {
        kprintln!("AID: DT не разбирается — ядро остановлено");
        arch::halt();
    };
    let mut platform = platform::discover(&fdt);
    if let Some(uart) = platform.uart {
        console::init_pl011(uart as usize);
    }
    kprintln!();
    kprintln!(
        "AID Nucleus {VERSION} · образ {} ({})",
        IMAGE_LEVEL.name(),
        IMAGE_LEVEL.title()
    );
    summary::stage_at("entry", entry);
    if let Some(info) = &handoff.info {
        let dropped = platform.apply_boot_info(info);
        kprintln!(
            "Вход через UEFI (aid-boot): память из карты UEFI — {} участков{}",
            platform.memory().len(),
            if dropped > 0 {
                ", лишние отброшены"
            } else {
                ""
            }
        );
        kprintln!(
            "@aid:handoff kind=uefi regions={} dropped={dropped}",
            platform.memory().len()
        );
        if let (Some(fb), Some((cols, rows))) = (platform.fb, console::fb_screen()) {
            kprintln!(
                "@aid:fb console=on width={} height={} stride={} cols={cols} rows={rows} base={:#x}",
                fb.width, fb.height, fb.stride, fb.base
            );
        }
    }
    bootargs::parse(platform.bootargs);
    // Режим службы (В6, ADR 059): на экране — сеанс и журнал для человека, без машинных строк.
    if bootargs::service_mode() && console::quiet_screen() {
        kprintln!("@aid:fb machine=hidden");
    }
    psci::set_conduit(platform.psci);

    let entry_el = entry_el as u8;
    // SAFETY: единственный вход BSP. Другие ЦП-ядра при опросе
    // исполняют только aid_probe_entry и не обращаются к CpuTable.
    let (system, classes) = unsafe { smp::initialize(&fdt, entry_el) };

    let Some(mode) = BootMode::choose(entry_el, system) else {
        panic!("неподдерживаемый уровень исключений при входе: EL{entry_el}");
    };
    let self_sync = arch::trace_clock(system);
    kprintln!("@aid:trace-clock self_sync={}", u8::from(self_sync));
    let best = IsaLevel::best(system);
    if IMAGE_LEVEL > best {
        panic!(
            "образ {} требует функций, которых нет у всех ЦП-ядер: {}",
            IMAGE_LEVEL.name(),
            summary::Missing(system, IMAGE_LEVEL)
        );
    }
    // SAFETY: единственная запись, до любого чтения; работает одно ЦП-ядро.
    unsafe {
        *BSP_EARLY.get() = Some(EarlyBoot {
            dtb,
            handoff: handoff.range(x0),
            loader_seed: handoff
                .info
                .as_ref()
                .map(|i| i.rng_seed())
                .filter(|s| s.iter().any(|&b| b != 0)),
            base,
            entry_el,
            mode,
            system,
            best,
            classes,
            platform,
        })
    };

    kprintln!(
        "Вход в EL{entry_el} → режим {}: {}",
        mode.letter(),
        mode.description()
    );
    match mode {
        BootMode::Vhe => {
            // SAFETY: EL2, MMU выключен, VHE есть у всех ЦП-ядер (BootMode::choose).
            unsafe { arch::enter_vhe() };
            kmain()
        }
        BootMode::Classic => {
            let (_, stack_top) = arch::boot_stack();
            arch::drop_to_el1(kmain_el1, stack_top, 0)
        }
        BootMode::El1Only => kmain(),
    }
}

extern "C" fn kmain_el1(_arg: usize) -> ! {
    kmain()
}

/// Срок сторожа журнала: init на настоящей плате с запасом укладывается в него.
const MEMLOG_WATCHDOG_NS: u64 = 180_000_000_000;

/// Сторож журнала сработал: ядро не дошло до итога за `MEMLOG_WATCHDOG_NS` — тёплая
/// перезагрузка (журнал сохранит `aid-boot`; итог в нём — «running»).
fn memlog_watchdog(_: aid_time::TimerId, _: u64) {
    panic::watchdog_end(MEMLOG_WATCHDOG_NS / 1_000_000_000);
}

/// Журнал на томе загрузки (`aid.log=esp`): зависшее ядро не дождётся выключения питания —
/// по сторожу оно само перезагрузится, и журнал сохранится.
fn arm_memlog_watchdog() {
    // В режиме службы система работает, сколько нужно: сторож перезагрузил бы исправную.
    // Журнал тогда сохраняет выключение из оболочки (`POWER` → `panic::finish`).
    if bootargs::service_mode() {
        return;
    }
    if console::memlog_active() && timer::add(MEMLOG_WATCHDOG_NS, 0, 0, memlog_watchdog).is_none() {
        kprintln!("Сторож журнала не взведён: таймеров нет.");
    }
}

/// Байт данных в буфере журнала размера `size` (с заголовком; `BootInfo::log` проверил, что
/// они помещаются в u32).
fn memlog_room(size: u64) -> u32 {
    u32::try_from(size.saturating_sub(aid_bootinfo::memlog::HEADER as u64)).unwrap_or(0)
}

/// Только путь BSP. Замыкание не может вернуть ссылку на раннее
/// состояние. Последнее чтение — до повторной релокации образа.
fn with_early<R>(read: impl FnOnce(&EarlyBoot) -> R) -> R {
    // SAFETY: aid_boot_main единожды заполнил ячейку до входа в kmain.
    // Оба вызова на том же ЦП-ядре при доступной тождественной карте.
    let state = unsafe { (*BSP_EARLY.get()).as_ref() };
    read(state.expect("раннее состояние загрузки не задано"))
}

/// Ядро в своём EL, MMU выключен: сводка, таблицы страниц, включение MMU.
fn kmain() -> ! {
    with_early(|state| {
        mm::early_on(state);
        summary::stage("early-mmu");
        summary::print(state);
        summary::stage("summary");
        mm::switch(state)
    })
}

/// Вторичное ЦП-ядро по VA (из `aid_secondary_entry` через `aid_mmu_on`).
extern "C" fn secondary_main(index: usize) -> ! {
    // Встреча — первой (MMU уже включён, CAS разрешён): опоздавшего не ждут (AUD2-03).
    if !smp::arrive(index) {
        smp::park_late(index);
    }
    // InitCell::get (Acquire) видит завершённую публикацию BSP до CPU_ON.
    let state = boot_state();
    arch::set_vbar(arch::vectors(state.mode == BootMode::Vhe, index));
    arch::disable_ttbr0();
    let stack = percore::get(index)
        .and_then(|c| c.stack())
        .unwrap_or((0, 0));
    percore::set_current(index, stack);
    arch::enable_serror();
    debug_assert!(mm::sealed(), "вход вторичного ЦП-ядра до закрытия TTBR1");
    if let Err(e) = irq::init_cpu() {
        panic!("GIC ЦП-ядра {index}: {e}");
    }
    timer::init_cpu();
    if let Err(e) = irq::its::join() {
        kprintln!("ITS: ЦП-ядро {index} без LPI — {e}");
    }
    if let Some(core) = percore::current() {
        core.online.store(1, core::sync::atomic::Ordering::Release);
    }
    sched::idle()
}

/// Временные копии Platform и результат InitCell::set должны покинуть
/// загрузочный стек до запуска аллокатора, вторичных ЦП-ядер и init.
#[inline(never)]
fn publish_platform(
    mode: BootMode,
    dtb: usize,
    handoff: Option<(u64, u64)>,
) -> (platform::Io, bool) {
    // Старые ссылки в DTB были физическими — перечитать через линейное отображение.
    // SAFETY: DTB лежит в ОЗУ, а ОЗУ отображено линейно; содержимое не менялось.
    match unsafe { Fdt::from_raw(mm::phys_to_virt(dtb) as *const u8) } {
        Ok(fdt) => {
            let mut platform = platform::discover(&fdt);
            // Путь UEFI: память, пакет и параметры — снова из BootInfo, а не из DT.
            let info = handoff.and_then(|(start, size)| {
                handoff::at(mm::phys_to_virt(start as usize), size as usize)
            });
            let armed = info.as_ref().is_some_and(|b| b.early_watchdog());
            let required = aid_bootinfo::FLAG_UEFI | aid_bootinfo::FLAG_PCI_CAPTURE;
            let captured = info
                .as_ref()
                .is_some_and(|b| b.flags() & required == required);
            if let Some(info) = info {
                platform.apply_boot_info(&info);
            }
            bootargs::set_cmdline(platform.bootargs);
            kprintln!("@aid:cmdline text={}", console::Quoted(platform.bootargs));
            // Память Normal, TTBR0 выключен. InitCell публикует полностью
            // собранное значение (Release). До запуска вторичных ещё далеко.
            if BOOT.set(BootState { mode, platform }).is_err() {
                panic!("повторная публикация состояния загрузки");
            }
            summary::print_numa(&fdt);
            (platform::discover_io(&fdt, captured), armed)
        }
        Err(e) => panic!("DTB по линейному адресу: {e}"),
    }
}

/// Ядро по виртуальным адресам (верхняя половина, TTBR1).
#[inline(never)]
fn kmain_va() -> ! {
    let mm = mm::state();
    // Консоль — первой: UART больше не доступен по физическому адресу.
    console::init_pl011(mm.uart_va);
    // Через смену карты переносим только числа и режим. Ни одной
    // ссылки на раннюю Platform в опубликованном состоянии нет.
    let (mode, dtb, handoff, room) = with_early(|b| {
        (
            b.mode,
            b.dtb,
            b.handoff,
            b.platform.memlog.map_or(0, |(_, size)| memlog_room(size)),
        )
    });
    console::init_memlog(mm.memlog_va, room);
    console::move_fb(mm.fb_va);
    // Указатели в данных (vtable, GOT) пока физические: их видно через TTBR0.
    // SAFETY: образ отображён по kva_base, .rodata ещё доступна на запись.
    if !unsafe { arch::relocate(mm.kaslr_offset) } {
        panic!("релокация не R_AARCH64_RELATIVE");
    }
    arch::set_load_delta(mm.kaslr_offset);
    // Запасной стек загрузочного ЦП-ядра (ADR 039): и под его номером, и под номером 0 —
    // для переполнения до того, как номер ЦП-ядра задан.
    arch::set_overflow_stack(0, arch::boot_overflow_top());
    arch::set_overflow_stack(smp::boot_index(), arch::boot_overflow_top());
    // Память теперь Normal: RMW-атомики разрешены — включить блокировку консоли
    // и данные загрузочного ЦП-ядра.
    console::enable_lock();
    percore::set_current(smp::boot_index(), arch::boot_stack());
    arch::set_vbar(arch::vectors(mode == BootMode::Vhe, smp::boot_index()));
    percore::check_stack_end();
    percore::measure_stack(0);
    mm::finish_switch();
    arch::enable_serror();
    let (io, early_watchdog) = publish_platform(mode, dtb, handoff);
    if let Some(core) = percore::current() {
        let used = core.stack_peak.load(core::sync::atomic::Ordering::Relaxed);
        kprintln!("@aid:stack-bsp used={used} size={}", arch::BOOT_STACK_SIZE);
    }
    summary::stage("mmu");
    let state = boot_state();
    summary::print_mm();
    frames::init();
    watchdog::adopt(early_watchdog, state.platform.bootargs);
    percore::reserve_data(smp::boot_index())
        .unwrap_or_else(|e| panic!("данные ядра: {e}"))
        .install();
    thread::init();
    summary::print_frames();
    // Журнал ядра для EL0 (ADR 060): строки до него (адреса KASLR в `@aid:mm`) в кольцо не идут.
    klog::init(bootargs::klog_bytes());
    let vhe = state.mode == BootMode::Vhe;
    let mut handlers = irq::init(&state.platform).unwrap_or_else(|e| panic!("GIC: {e}"));
    if let Err(e) = timer::init(&state.platform, vhe, &mut handlers) {
        panic!("прерывания: {e}");
    }
    if let Err(e) = ipi::init(&mut handlers) {
        panic!("почтовые ящики: {e}");
    }
    // ITS — до устройств: MSI функций PCI идут через него (ADR 034).
    let controllers = match io.pci_mode {
        platform::PciMode::Native => state.platform.gic.map(|g| g.its).unwrap_or_default(),
        platform::PciMode::Observe(_) => Default::default(),
    };
    match irq::its::init(&controllers) {
        Ok(Some(i)) => {
            kprintln!(
                "ITS {:#x}: DeviceID до 2^{}, запись ITT {} байт, первая коллекция LPI готова",
                i.base,
                i.dev_bits,
                i.itt_entry
            );
            kprintln!(
                "@aid:its base={:#x} dev_bits={} itt_entry={} first={} count={}",
                i.base,
                i.dev_bits,
                i.itt_entry,
                i.unit,
                i.count
            );
        }
        Ok(None) => {}
        Err(e) => kprintln!("ITS: не запущен — {e}; MSI нет"),
    }
    // SMMU — до устройств: StreamID функций PCI — только у запущенной SMMU.
    let msi_frame = dev::probe_v2m(&state.platform, &io);
    match smmu::init(
        &io,
        &mut handlers,
        msi_frame.as_ref().map(irq::v2m::Controller::span),
        dma::on_eventq,
    ) {
        Ok(Some(i)) => {
            kprintln!(
                "SMMUv3 {:#x}: StreamID до 2^{}, таблица потоков {}, гранула доменов {}, OAS {} бит{}; DMA без домена блокируется",
                i.base,
                i.sid_bits,
                if i.two_level {
                    "двухуровневая"
                } else {
                    "линейная"
                },
                i.granule.name(),
                i.oas_bits,
                if i.stage2 {
                    ", есть этап 2"
                } else {
                    ""
                }
            );
            kprintln!(
                "@aid:smmu base={:#x} sid_bits={} two_level={} granule={} oas={} first={} count={}",
                i.base,
                i.sid_bits,
                u8::from(i.two_level),
                i.granule.name(),
                i.oas_bits,
                i.unit,
                i.ready
            );
        }
        Ok(None) => {}
        Err(e) => kprintln!("SMMUv3: не запущена — {e}; DMA через неё запрещён"),
    }
    handlers
        .publish()
        .unwrap_or_else(|e| panic!("обработчики IRQ: {e}"));
    let devices = dev::init(&state.platform, &io, msi_frame);
    kprintln!("Устройства для драйверов EL0: {devices} (virtio-mmio и мосты PCIe)");
    kprintln!("@aid:devices count={devices}");
    if let Some(core) = percore::current() {
        core.online.store(1, core::sync::atomic::Ordering::Release);
    }
    summary::print_irq();
    summary::stage("irq");
    watchdog::progress();
    // Самописец (ADR 053) — до вторичных ЦП-ядер: их прерывания и просьбы тоже в нём.
    trace::init();
    let prepared = smp::prepare_secondaries(state.mode, secondary_main);
    let smp = smp::start_secondaries(prepared);
    summary::stage("smp");
    watchdog::progress();
    summary::print_smp(&smp);
    if irq::its::running() {
        kprintln!("@aid:lpi targets={} online={} vectors={}", irq::its::count(), smp.online, irq::LPI_MAX);
    }
    summary::print_mitigations();
    // Классы ЦП-ядер по измерениям (ADR 052): вторичные ЦП-ядра в сети и принимают просьбы.
    calib::run_all(state.platform.pmu);
    summary::stage("calib");
    let policy = aid_sched::placement::BASELINE;
    let requested = bootargs::cmdline()
        .split_ascii_whitespace()
        .filter_map(|arg| arg.strip_prefix("aid.sched="))
        .next_back();
    if requested.is_some_and(|name| name != policy) {
        kprintln!("Неизвестная политика aid.sched, выбрана {policy}");
    }
    kprintln!("@aid:policy name={policy} queue=eevdf placement=static migration=0");
    watchdog::progress();
    // Эрраты ЦП-ядер (aid_hwgraph::errata): на плате с Cortex-A520 видно, затронута ли
    // ревизия, — обход выбирает себе каждое ЦП-ядро (arch::vectors).
    let spec_unpriv = smp::table()
        .cpus()
        .iter()
        .filter(|c| c.state.ok())
        .filter(|c| {
            bootargs::force_spec_unpriv()
                || aid_hwgraph::errata(aid_hwgraph::Midr(c.regs.midr))
                    .contains(aid_hwgraph::Errata::SPEC_UNPRIV_LOAD)
        })
        .count();
    kprintln!(
        "@aid:errata spec_unpriv_cores={spec_unpriv} forced={}",
        u8::from(bootargs::force_spec_unpriv())
    );
    selftest::run();
    summary::stage("selftests");
    // После самопроверок: `timers` сверяет пустую очередь таймеров, а раньше сторож и не
    // сработал бы — на загрузочном ЦП-ядре до них прерывания замаскированы (открывают их только
    // `selftest::wait_irq` и простой планировщика). Ранний аппаратный
    // сторож, если его взвёл загрузчик, остаётся до старта init.
    watchdog::progress();
    arm_memlog_watchdog();
    console::enable_deferred_uart();
    user::run_init(state.platform.initrd, after_init)
}

/// После завершения init (код уже напечатан строкой `@aid:init exit=…`).
fn after_init(code: i64) -> ! {
    summary::stage("init");
    summary::print_time();
    panic::finish_init(code)
}
