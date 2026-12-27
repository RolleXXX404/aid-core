// SPDX-License-Identifier: Apache-2.0
//! Интеграционная матрица QEMU: модели ЦП × EL входа × GIC × топология × память.

use aid_hwgraph::IsaLevel;
use crate::qemu::{Keyboard, PciBars, PciPort};
use crate::run;

/// Какие устройства virtio-mmio подключить перед запуском.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Transports {
    Standard,
    Empty,
    /// Явное требование консоли при пустых слотах. Единственная ошибка init.
    MissingConsole,
}

/// Кейс: машина, параметры ядра и ожидания `(событие, ключ, значение)` по строкам `@aid:`.
#[derive(Clone, Copy)]
pub struct Case {
    pub name: &'static str,
    pub cpu: &'static str,
    pub smp: u32,
    pub clusters: u32,
    pub numa: u32,
    pub rng: bool,
    pub net_pair: bool,
    pub gpu: bool,
    pub keyboard: Option<Keyboard>,
    pub gic: u8,
    pub secure: bool,
    pub transports: Transports,
    pub el2: bool,
    /// `None` — уровень по модели ЦП (run::auto_level).
    pub level: Option<IsaLevel>,
    pub selftest: &'static str,
    /// Дополнительные параметры ядра.
    pub append: &'static str,
    pub expect: &'static [(&'static str, &'static str, &'static str)],
    /// Подстрока, которая должна найтись в символизированном бэктрейсе.
    pub crash_symbol: Option<&'static str>,
    /// Через EDK2 и aid-boot (раздел 5.1); нет прошивки — кейс пропускается.
    pub uefi: bool,
    /// SMMUv3 и устройство edu на PCIe (`Machine::smmu`).
    pub smmu: bool,
    /// Две функции edu с общим StreamID и DeviceID (`Machine::edu_pair`).
    pub edu_pair: bool,
    pub pci_bars: Option<PciBars>,
    pub four_pci_roots: bool,
    pub pci_port: Option<PciPort>,
    /// Журнал на ESP (`aid.log=esp`, путь UEFI): перезагрузка гостя — не конец, после
    /// прогона сверяется `AID/LOG.TXT` (`run::check_esp_log`).
    pub esp_log: bool,
    /// С `uefi`: прошивка в режиме ACPI, DT строит `aid-boot` (`Machine::acpi`, ADR 044).
    pub acpi: bool,
    /// Только отладочное ядро (параметры и проверки, которых в release нет): в release — пропуск.
    pub debug_only: bool,
    /// Режим службы init (`aid.init=service`): оболочка на UART, сценарий — в порт (M-b).
    pub service: Option<&'static run::Service>,
    /// ОЗУ гостя, МиБ (0 — по умолчанию у `Machine`).
    pub mem_mib: u32,
    /// Проверка ОЗУ без ядра (`aid.ramtest=1`, ADR 048): после прогона сверяется
    /// `AID/RAMTEST.TXT` (`run::check_ramtest`).
    pub ramtest: bool,
    /// Журнал QR-кодами (`aid.qr=1`, ADR 049): снимки экрана собираются в журнал и сверяются с
    /// выводом в порт (`run::check_qr`).
    pub qr: bool,
    /// `-icount shift=0` (`Machine::icount`): детерминированное время гостя — калибровка ЦП-ядер
    /// без шума TCG (ADR 052).
    pub icount: bool,
    /// Порядок событий: первые появления этих имён — по порядку (`AID-TST-0016`).
    pub order: &'static [&'static str],
    /// С `qr`: ожидания по событиям журнала, собранного из QR (`AID-TST-0017`).
    pub qr_expect: &'static [Expect],
    /// Конец — сторож пользовательской среды (`run::Expected::Watchdog`, ADR 060).
    pub watchdog: bool,
}

pub type Expect = (&'static str, &'static str, &'static str);

/// Добавляется только при наличии ELF программы из порта Rust std.
pub const STD_SERVICE: Case = Case {
    name: "service-std",
    smp: 2,
    service: Some(&run::SERVICE_STD),
    expect: &[("power", "op", "off"), OK],
    ..BASE
};

/// Отдельный профиль SDK. Обычная матрица не требует внешних крейтов.
pub const WASM_CASES: [Case; 2] = [
    Case {
        name: "wasm-services",
        smp: 4,
        rng: true,
        append: "aid.wasm_test=1 aid.rng_test=1",
        expect: &[
            ("@wasi", "files", "2"), ("@wasi", "bytes", "16384"), ("@wasi", "random", "64"),
            ("@wasi", "limited", "1"), ("@wasi", "trapped", "1"), ("@wasi", "returned", "1"),
            ("@wasi", "open_trap_bytes", "7"),
            INIT_OK, THREADS_CLEAN, PROCS_CLEAN, CAPS_CLEAN, PAGES_CLEAN, CHANNELS_CLEAN,
            TIMERS_CLEAN, RINGS_CLEAN, PORTS_CLEAN, MEMOBJS_CLEAN, DEVICES_CLEAN, OK,
        ],
        ..BASE
    },
    Case {
        name: "service-wasm",
        smp: 2,
        service: Some(&run::SERVICE_WASM),
        expect: &[("power", "op", "off"), OK],
        ..BASE
    },
];

const OK: Expect = ("done", "status", "ok");
/// Консоль на кадровом буфере GOP (`ramfb` в машинах UEFI, ADR 046).
const FB_ON: Expect = ("fb", "console", "on");
/// Режим службы: экран не показывает машинные строки `@aid:` (В6, ADR 059).
const FB_QUIET: Expect = ("fb", "machine", "hidden");
const BRK_OK: Expect = ("selftest", "result", "ok");
const MMU_ON: Expect = ("mm", "mmu", "on");
/// MMU включён рано, тождественной картой (ADR 050): иначе ядро до MMU шло бы без кэшей.
const EARLY_MMU: Expect = ("mm", "early", "1");
/// Калибровка ЦП-ядер (ADR 052) замерила все ЦП-ядра в сети: ни одно не промолчало.
const CALIBRATED: Expect = ("hwmodel", "unmeasured", "0");
/// Самописец (ADR 053) включён: буфер создан, категории самописца (`cat::RECORDER`).
const RECORDER: Expect = ("trace-init", "mask", "0x1f");
const G4K: Expect = ("mm", "granule", "4K");
const G16K: Expect = ("mm", "granule", "16K");
const KASLR_ON: Expect = ("mm", "kaslr", "on");
const FRAMES: Expect = ("selftest", "name", "frames");
const IRQ: Expect = ("selftest", "name", "irq");
const TIMERS: Expect = ("selftest", "name", "timers");
/// Без тика: за 10 мс простоя — ни одного прерывания таймера.
const TICKLESS: Expect = ("selftest", "idle_irqs", "0");
const SMP_TEST: Expect = ("selftest", "name", "smp");
/// DMA устройства edu через домен SMMU и отказы трансляции.
const SMMU_TEST: Expect = ("selftest", "name", "smmu");
/// init взял edu с доменом DMA и проверил его (а не обошёл как функцию за незапущенной SMMU).
const DMA_TESTED: Expect = (
    "user",
    "text",
    "домены DMA: edu за SMMU — чтение, запись, отказы (и уведомление о них), MSI и снятие проверены",
);
const NO_DROPS: Expect = ("selftest", "dropped", "0");
/// init отработал в EL0 и вышел с кодом 0.
const INIT_OK: Expect = ("init", "exit", "0");
const INIT_SPOKE: Expect = ("user", "name", "init");
/// Завершение init закрыло все его capabilities: отзывателей-сирот не осталось.
const CAPS_CLEAN: Expect = ("caps", "revokers", "0");
/// Все потоки init разобраны: слоты TCB вернулись в таблицу.
const THREADS_CLEAN: Expect = ("sched", "live_threads", "0");
/// Процессы из загрузочного пакета завершились, их адресные пространства разобраны без
/// расхождений в кадрах.
const PROCS_CLEAN: Expect = ("proc", "live", "0");
const PAGES_CLEAN: Expect = ("proc", "leaked_pages", "0");
/// Объекты памяти освобождены вместе с последними ссылками на них.
const MEMOBJS_CLEAN: Expect = ("vm", "memobjs", "0");
/// Закреплённых ядром объектов памяти — один: буфер трассировки (ADR 053).
const TRACE_WIRED: Expect = ("vm", "wired", "1");
/// Пулы (ADR 057): после init остался только корневой пул программ, деньги и квоты всех пулов
/// вернулись, кадры пула программ все свободны.
const POOLS_LIVE: Expect = ("pools", "live", "1");
const POOLS_MONEY: Expect = ("pools", "root_used", "0");
const POOLS_OBJS: Expect = ("pools", "objs", "0");
const POOLS_FRAMES: Expect = ("pools", "user_leaked", "0");
/// Каналы освобождены вместе с последними capabilities на их концы.
const CHANNELS_CLEAN: Expect = ("objs", "channels", "0");
const TIMERS_CLEAN: Expect = ("objs", "timers", "0");
const RINGS_CLEAN: Expect = ("objs", "rings", "0");
/// Порты освобождены: последние ссылки (capability и привязки источников) отпущены.
const PORTS_CLEAN: Expect = ("objs", "ports", "0");
/// Сроки колец (`CLOCK_SLEEP` в кольце) не остались в очередях таймеров: отменённые и
/// разобранные сняты, в том числе на чужих ЦП-ядрах.
const SLEEPS_CLEAN: Expect = ("objs", "sleeps", "0");
/// Режим опроса колец снят вместе с кольцами: ни одно ЦП-ядро ничего не опрашивает.
const POLLS_CLEAN: Expect = ("objs", "polls", "0");
/// Домены DMA разобраны вместе с последними capabilities на них.
const DMA_CLEAN: Expect = ("objs", "dma_domains", "0");
const DMA_HELD_CLEAN: Expect = ("objs", "dma_held", "0");
/// Устройства, взятые драйверами, возвращены вместе с последними capabilities.
const DEVICES_CLEAN: Expect = ("devices", "claimed", "0");
/// Таймер ядра: физический EL1 (режимы K, E) или EL2 (режим H).
const TIMER_EL1: Expect = ("irq", "timer_intid", "30");
const TIMER_EL2: Expect = ("irq", "timer_intid", "26");

/// Основа кейса: cortex-a53, 4 ЦП-ядра, GICv3, вход в EL2, самопроверки по умолчанию.
const BASE: Case = Case {
    name: "",
    cpu: "cortex-a53",
    smp: 4,
    clusters: 0,
    numa: 0,
    rng: false,
    net_pair: false,
    gpu: false,
    keyboard: None,
    gic: 3,
    secure: false,
    transports: Transports::Standard,
    el2: true,
    level: None,
    selftest: "brk,frames,mem,irq,timers,smp,ports",
    append: "",
    expect: &[],
    crash_symbol: None,
    uefi: false,
    smmu: false,
    edu_pair: false,
    pci_bars: None,
    four_pci_roots: false,
    pci_port: None,
    esp_log: false,
    acpi: false,
    debug_only: false,
    service: None,
    mem_mib: 0,
    ramtest: false,
    qr: false,
    icount: false,
    order: &[],
    qr_expect: &[],
    watchdog: false,
};

/// В DSDT сначала идут дополнительные корни, а edu остаётся на шине 0.
const FOUR_ROOTS: Case = Case {
    cpu: "max",
    smp: 2,
    uefi: true,
    acpi: true,
    smmu: true,
    four_pci_roots: true,
    ..BASE
};

/// Отдельно от TCG. На KVM проверяем настоящую доставку MSI от устройства
/// через виртуальный ITS. Одного продвижения GITS_CREADR для этого мало.
const HOST: Case = Case { cpu: "host", el2: false, ..BASE };

const MIXED_ARGS: &str = "aid.tty=uart,vcon aid.ramfs=uart aid.sched=baseline aid.profile=1";
const MIXED_EXPECT: &[Expect] = &[
    ("policy", "name", "baseline"), ("hist", "name", "wake"),
    ("proc-spawn", "name", "fs"), ("spi-level", "failed", "0"), ("power", "op", "off"), OK,
];

/// Уровень и гранулу определяет процессор хоста. Обе нагрузки идут
/// с одним числом ЦП, той же политикой и включённым профилем.
const HOST_IO: Case = Case {
    smp: 4,
    rng: true,
    expect: &[
        ("policy", "name", "baseline"), ("hist", "name", "irq"),
        ("@rng-burst", "reads", "64"), ("@rng-burst", "bytes", "64"),
        ("user", "text", "virtio-rng проверен, устройство сброшено и повторно открыто"),
        ("@media", "remount", "1"), ("@file-clients", "synced", "2"),
        ("@file-clients", "cancelled", "1"), ("@file-remount", "verified", "8192"),
        ("@pager-evict", "readers", "2"), ("@pager-evict", "retry", "1"),
        INIT_OK, THREADS_CLEAN, PROCS_CLEAN, CAPS_CLEAN, PAGES_CLEAN,
        CHANNELS_CLEAN, RINGS_CLEAN, TIMERS_CLEAN, PORTS_CLEAN, DEVICES_CLEAN,
        MEMOBJS_CLEAN, POOLS_LIVE, POOLS_MONEY, POOLS_OBJS, POOLS_FRAMES, OK,
    ],
    ..HOST
};

pub const KVM_CASES: &[Case] = &[
    Case {
        name: "kvm-fat32-write",
        append: "aid.sched=baseline aid.profile=1 aid.rng_burst=1 aid.media_test=fat32",
        ..HOST_IO
    },
    Case {
        name: "kvm-exfat-write",
        append: "aid.sched=baseline aid.profile=1 aid.rng_burst=1 aid.media_test=exfat",
        ..HOST_IO
    },
    Case {
        name: "kvm-mixed",
        service: Some(&run::SERVICE_MIXED),
        append: MIXED_ARGS,
        expect: MIXED_EXPECT,
        ..HOST
    },
    Case {
        name: "kvm-uart-rearm",
        service: Some(&run::SERVICE_UART_REARM),
        append: MIXED_ARGS,
        expect: MIXED_EXPECT,
        ..HOST
    },
    Case {
        name: "kvm-smmu-edu",
        smp: 4,
        smmu: true,
        append: "aid.ipc_trace=1",
        selftest: "brk,frames,mem,irq,timers,smp,ports,smmu",
        expect: &[
            ("@first-peer", "budget", "1"), ("@first-peer", "unlimited", "1"),
            ("@ipc-trace", "masks", "4"), ("@ipc-trace", "wrap", "1"),
            ("@ipc-trace", "last_slot", "1"), ("@ipc-trace", "resumed", "1"),
            ("boot", "el", "1"), MMU_ON, SMMU_TEST, DMA_TESTED, INIT_OK,
            DMA_CLEAN, DEVICES_CLEAN, PAGES_CLEAN, OK,
        ],
        ..HOST
    },
    Case {
        name: "kvm-screen",
        smp: 2,
        uefi: true,
        keyboard: Some(Keyboard::Virtio),
        service: Some(&run::SERVICE_SCREEN),
        expect: &[FB_ON, ("proc-spawn", "name", "kbd"), ("power", "op", "off"), OK],
        ..HOST
    },
    Case {
        name: "kvm-acpi-usb",
        smp: 2,
        uefi: true,
        acpi: true,
        smmu: true,
        keyboard: Some(Keyboard::Usb),
        service: Some(&run::SERVICE_USB_SCREEN),
        expect: &[
            ("platform", "model", "ACPI: BOCHS BXPC"), FB_ON,
            ("proc-spawn", "name", "usbkbd"), ("proc-spawn", "name", "fbterm"),
            ("power", "op", "off"), OK,
        ],
        ..HOST
    },
];

/// Для проверок с пропуском номера ЦП-ядра используем режим службы.
const STACK_FAILURE: Case = Case {
    smp: 4,
    debug_only: true,
    selftest: "irq,lpi,smp",
    service: Some(&run::SERVICE),
    ..BASE
};

pub const CASES: &[Case] = &[
    Case {
        name: "vblk-late-used",
        debug_only: true,
        append: "aid.blk_late=1 aid.edge_late=1",
        expect: &[
            ("@vblk-late", "checked", "1"), ("@vblk-recheck", "used", "1"),
            INIT_OK, THREADS_CLEAN, PROCS_CLEAN, CAPS_CLEAN, PAGES_CLEAN,
            MEMOBJS_CLEAN, POOLS_LIVE, DEVICES_CLEAN, OK,
        ],
        ..BASE
    },
    Case {
        name: "ring-cancel-queue",
        debug_only: true,
        append: "aid.ring_race=1",
        expect: &[
            ("@ring-cancel", "queues", "5"), ("@ring-cancel", "once", "1"),
            ("@ring-cancel", "rearm", "1"), ("@cq-reserve", "overflow", "0"),
            INIT_OK, THREADS_CLEAN, PROCS_CLEAN, CAPS_CLEAN, PAGES_CLEAN,
            MEMOBJS_CLEAN, POOLS_LIVE, RINGS_CLEAN, CHANNELS_CLEAN, PORTS_CLEAN, OK,
        ],
        ..BASE
    },
    Case {
        name: "service-mixed",
        service: Some(&run::SERVICE_MIXED),
        append: MIXED_ARGS,
        expect: MIXED_EXPECT,
        ..BASE
    },
    Case {
        name: "service-uart-rearm",
        service: Some(&run::SERVICE_UART_REARM),
        append: MIXED_ARGS,
        expect: MIXED_EXPECT,
        ..BASE
    },
    Case {
        name: "rng-burst",
        smp: 4,
        rng: true,
        append: "aid.rng_test=1 aid.rng_burst=1",
        expect: &[
            ("@rng-burst", "reads", "64"), ("@rng-burst", "bytes", "64"),
            ("user", "text", "virtio-rng проверен, устройство сброшено и повторно открыто"),
            INIT_OK, THREADS_CLEAN, PROCS_CLEAN, CAPS_CLEAN, PAGES_CLEAN,
            CHANNELS_CLEAN, RINGS_CLEAN, PORTS_CLEAN, DEVICES_CLEAN, OK,
        ],
        ..BASE
    },
    // Вытеснение на одном ядре. Во время операции второй поток
    // должен увидеть занятое отображение во всех четырёх фазах.
    Case {
        name: "vm-steps-4k",
        cpu: "cortex-a53",
        smp: 1,
        append: "aid.granule=4k aid.vm_steps=1 aid.profile=1",
        debug_only: true,
        expect: &[
            G4K,
            ("frame-zero", "bytes", "4096"), ("frame-zero", "zva", "64"), ("frame-zero", "guards", "2"),
            ("hist", "name", "populate"),
            ("@vm-steps", "busy", "15"),
            ("@vm-steps", "rollback", "1"),
            ("@vm-steps", "cancel", "1"),
            ("@vm-steps", "reclaim", "1"),
            ("@vm-reclaim", "observed", "1"),
            ("@vm-reclaim", "event", "1"),
            ("@vm-reclaim", "frames", "0"),
            ("@vm-reclaim", "used", "0"),
            ("vm-work", "cancelled", "1"),
            INIT_OK,
            THREADS_CLEAN,
            PROCS_CLEAN,
            MEMOBJS_CLEAN,
            PAGES_CLEAN,
            OK,
        ],
        ..BASE
    },
    Case {
        name: "vm-steps-16k",
        cpu: "max",
        level: Some(IsaLevel::A2),
        smp: 4,
        append: "aid.granule=16k aid.vm_steps=1 aid.profile=1",
        debug_only: true,
        expect: &[
            G16K,
            ("frame-zero", "bytes", "16384"), ("frame-zero", "guards", "2"),
            ("hist", "name", "populate"),
            ("@decommit-range", "mask", "63"),
            ("@vm-steps", "busy", "15"),
            ("@vm-steps", "rollback", "1"),
            ("@vm-steps", "cancel", "1"),
            ("@vm-steps", "reclaim", "1"),
            ("@vm-reclaim", "observed", "1"),
            ("@vm-reclaim", "event", "1"),
            ("@vm-reclaim", "frames", "0"),
            ("@vm-reclaim", "used", "0"),
            ("vm-work", "cancelled", "1"),
            INIT_OK,
            THREADS_CLEAN,
            PROCS_CLEAN,
            MEMOBJS_CLEAN,
            PAGES_CLEAN,
            OK,
        ],
        ..BASE
    },
    // Короткий потомок на соседнем ЦП не обгоняет публикацию запуска.
    Case {
        name: "spawn-order",
        smp: 4,
        debug_only: true,
        append: "aid.spawn_pause=5000",
        expect: &[
            ("spawn-hold", "us", "5000"), ("proc-exit", "code", "91"),
            INIT_OK, THREADS_CLEAN, PROCS_CLEAN, CAPS_CLEAN, PAGES_CLEAN,
            MEMOBJS_CLEAN, POOLS_LIVE, OK,
        ],
        ..BASE
    },
    // Снятие echo, уже ждущего в IPC_RECV на другом ЦП-ядре.
    // После публикации смерти задержан только завершающий путь ядра.
    Case {
        name: "terminate-blocked",
        smp: 4,
        debug_only: true,
        append: "aid.terminate_test=wait aid.exit_pause=20000",
        expect: &[
            ("wait-handoff", "remote", "1"),
            ("@terminate-reuse", "blocked", "4"), ("@terminate-reuse", "used", "0"),
            INIT_OK, THREADS_CLEAN, PROCS_CLEAN, CAPS_CLEAN, PAGES_CLEAN,
            MEMOBJS_CLEAN, POOLS_LIVE, OK,
        ],
        ..BASE
    },
    Case {
        name: "a53-el2-classic",
        append: "aid.ipc_trace=1",
        expect: &[
            ("trace-clock", "self_sync", "0"),
            ("@first-peer", "budget", "1"), ("@first-peer", "unlimited", "1"),
            ("@ipc-trace", "masks", "4"), ("@ipc-trace", "wrap", "1"),
            ("@ipc-trace", "last_slot", "1"), ("@ipc-trace", "resumed", "1"),
            ("@cq-reserve", "cases", "15"),
            ("@cq-reserve", "overflow", "0"),
            ("@cq-reserve", "rollback", "1"),
            ("@port-capacity", "filled", "32"), ("@port-capacity", "denied", "1"),
            ("@port-capacity", "drained", "32"),
            ("@driver-events", "split", "1"),
            ("@driver-events", "packets", "70"),
            ("@driver-events", "signals", "70"),
            ("@driver-events", "detached", "1"),
            ("@ipc-extra-process", "returned", "3"),
            ("ipc", "leased", "0"),
            ("ipc", "payload_pages", "0"),
            ("@ipc-extra", "cancelled", "216"),
            ("@ipc-extra", "retry", "ok"),
            ("@ipc-extra", "snapshot", "ok"),
            ("@ucb", "returned", "1"),
            ("@ucb-pool", "granule", "4096"),
            ("@ucb-pool", "failures", "4"),
            ("@ucb-pool", "retry", "ok"),
            ("@ucb-pool", "used", "0"),
            ("boot", "entry_el", "2"),
            ("boot", "mode", "K"),
            ("boot", "el", "1"),
            ("hw", "cores", "4"),
            ("hw", "probed", "4"),
            ("hw", "sys_level", "A0"),
            ("hw", "vhe", "0"),
            MMU_ON,
            EARLY_MMU,
            CALIBRATED,
            RECORDER,
            ("mm", "el", "1"),
            G4K,
            ("mm", "va_bits", "48"),
            KASLR_ON,
            FRAMES,
            ("frames", "frame_bytes", "4096"),
            IRQ,
            ("irq", "gic", "3"),
            TIMER_EL1,
            TIMERS,
            TICKLESS,
            SMP_TEST,
            ("smp", "online", "4"),
            INIT_OK,
            INIT_SPOKE,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            MEMOBJS_CLEAN,
            POOLS_LIVE,
            POOLS_MONEY,
            POOLS_OBJS,
            POOLS_FRAMES,
            TRACE_WIRED,
            CHANNELS_CLEAN,
            TIMERS_CLEAN,
            RINGS_CLEAN,
            PORTS_CLEAN,
            SLEEPS_CLEAN,
            POLLS_CLEAN,
            DEVICES_CLEAN,
            BRK_OK,
            OK,
        ],
        ..BASE
    },
    // Вариант из подсказки AID-TST-0003. К моменту запуска init нет
    // самопроверок irq и timers, которые заранее подняли бы счётчики.
    Case {
        name: "brk-only",
        cpu: "max",
        smp: 1,
        append: "aid.ecv=off",
        selftest: "brk",
        expect: &[
            ("trace-clock", "self_sync", "0"),
            ("selftest", "name", "brk"), BRK_OK, INIT_OK, CAPS_CLEAN,
            THREADS_CLEAN, PROCS_CLEAN, PAGES_CLEAN, TIMERS_CLEAN, SLEEPS_CLEAN, OK,
        ],
        ..BASE
    },
    Case {
        // Два состояния безопасности GIC и BSP в конце списка CPU.
        // Остальные ядра сохраняют собственную топологию и MPIDR.
        name: "gicv3-ns-bsp",
        secure: true,
        smp: 4,
        debug_only: true,
        append: "aid.bsp_test=last",
        expect: &[
            ("gic-dist", "ds", "0"),
            ("gic-dist", "bsp", "3"),
            ("smp", "online", "4"),
            ("lpi", "targets", "4"),
            IRQ,
            TIMER_EL1,
            SMP_TEST,
            INIT_OK,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            DEVICES_CLEAN,
            OK,
        ],
        ..BASE
    },
    Case {
        name: "a53-el1-only",
        smp: 2,
        el2: false,
        append: "aid.zva=off",
        expect: &[
            ("frame-zero", "bytes", "4096"), ("frame-zero", "zva", "0"), ("frame-zero", "guards", "2"),
            ("boot", "entry_el", "1"),
            ("boot", "mode", "E"),
            ("hw", "probed", "2"),
            MMU_ON,
            EARLY_MMU,
            CALIBRATED,
            RECORDER,
            G4K,
            IRQ,
            TIMER_EL1,
            TIMERS,
            TICKLESS,
            SMP_TEST,
            ("smp", "online", "2"),
            INIT_OK,
            INIT_SPOKE,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            MEMOBJS_CLEAN,
            POOLS_LIVE,
            POOLS_MONEY,
            POOLS_OBJS,
            POOLS_FRAMES,
            TRACE_WIRED,
            CHANNELS_CLEAN,
            TIMERS_CLEAN,
            RINGS_CLEAN,
            PORTS_CLEAN,
            SLEEPS_CLEAN,
            POLLS_CLEAN,
            DEVICES_CLEAN,
            BRK_OK,
            OK,
        ],
        ..BASE
    },
    Case {
        name: "a72-gicv2",
        cpu: "cortex-a72",
        gic: 2,
        // Обход эрраты Cortex-A520/A510 на всех ЦП-ядрах: вариант векторов EL1 с TLBI перед
        // возвратом в EL0 (затронутых моделей в QEMU нет).
        append: "aid.errata=spec-unpriv",
        expect: &[
            ("mitigations", "bhb", "unmitigated"),
            ("boot", "mode", "K"),
            ("errata", "forced", "1"),
            ("platform", "gic", "2"),
            ("hw", "probed", "4"),
            MMU_ON,
            EARLY_MMU,
            CALIBRATED,
            RECORDER,
            G4K,
            IRQ,
            ("irq", "gic", "2"),
            TIMER_EL1,
            TIMERS,
            TICKLESS,
            SMP_TEST,
            ("smp", "online", "4"),
            INIT_OK,
            INIT_SPOKE,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            MEMOBJS_CLEAN,
            POOLS_LIVE,
            POOLS_MONEY,
            POOLS_OBJS,
            POOLS_FRAMES,
            TRACE_WIRED,
            CHANNELS_CLEAN,
            TIMERS_CLEAN,
            RINGS_CLEAN,
            PORTS_CLEAN,
            SLEEPS_CLEAN,
            POLLS_CLEAN,
            DEVICES_CLEAN,
            BRK_OK,
            OK,
        ],
        ..BASE
    },
    Case {
        name: "a76-vhe-a1",
        cpu: "cortex-a76",
        level: Some(IsaLevel::A1),
        expect: &[
            ("@ipc-extra-process", "returned", "3"),
            ("ipc", "leased", "0"),
            ("ipc", "payload_pages", "0"),
            ("@ipc-extra", "cancelled", "216"),
            ("@ipc-extra", "retry", "ok"),
            ("@ipc-extra", "snapshot", "ok"),
            ("@ucb", "returned", "1"),
            ("@ucb-pool", "granule", "16384"),
            ("@ucb-pool", "failures", "3"),
            ("@ucb-pool", "retry", "ok"),
            ("@ucb-pool", "used", "0"),
            ("mitigations", "entry", "loop24"),
            ("boot", "image", "A1"),
            ("boot", "mode", "H"),
            ("boot", "el", "2"),
            ("hw", "sys_level", "A1"),
            ("hw", "vhe", "1"),
            MMU_ON,
            EARLY_MMU,
            CALIBRATED,
            RECORDER,
            ("mm", "el", "2"),
            G16K,
            ("mm", "va_bits", "47"),
            FRAMES,
            ("frames", "frame_bytes", "16384"),
            IRQ,
            ("irq", "gic", "3"),
            TIMER_EL2,
            TIMERS,
            TICKLESS,
            SMP_TEST,
            ("smp", "online", "4"),
            INIT_OK,
            INIT_SPOKE,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            MEMOBJS_CLEAN,
            POOLS_LIVE,
            POOLS_MONEY,
            POOLS_OBJS,
            POOLS_FRAMES,
            TRACE_WIRED,
            CHANNELS_CLEAN,
            TIMERS_CLEAN,
            RINGS_CLEAN,
            PORTS_CLEAN,
            SLEEPS_CLEAN,
            POLLS_CLEAN,
            DEVICES_CLEAN,
            BRK_OK,
            OK,
        ],
        ..BASE
    },
    Case {
        name: "max-2-clusters",
        cpu: "max",
        smp: 8,
        clusters: 2,
        level: Some(IsaLevel::A2),
        expect: &[
            ("@driver-events", "split", "1"),
            ("@driver-events", "packets", "70"),
            ("@driver-events", "detached", "1"),
            ("boot", "mode", "H"),
            ("hw", "cores", "8"),
            ("hw", "probed", "8"),
            ("hw", "clusters", "2"),
            ("hw", "topo", "cpu-map"),
            ("hw", "mixed_clusters", "0"),
            ("platform", "its", "0x8080000"),
            MMU_ON,
            EARLY_MMU,
            CALIBRATED,
            RECORDER,
            G16K,
            ("mm", "kaslr_src", "rndr"),
            IRQ,
            TIMER_EL2,
            TIMERS,
            TICKLESS,
            SMP_TEST,
            ("smp", "online", "8"),
            INIT_OK,
            INIT_SPOKE,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            MEMOBJS_CLEAN,
            POOLS_LIVE,
            POOLS_MONEY,
            POOLS_OBJS,
            POOLS_FRAMES,
            TRACE_WIRED,
            CHANNELS_CLEAN,
            TIMERS_CLEAN,
            RINGS_CLEAN,
            PORTS_CLEAN,
            SLEEPS_CLEAN,
            POLLS_CLEAN,
            DEVICES_CLEAN,
            BRK_OK,
            OK,
        ],
        ..BASE
    },
    // Запасной путь топологии (ADR 051): QEMU всегда даёт `cpu-map`, а без него (плата без PPTT)
    // кластеры угадываются по MPIDR. QEMU разносит ЦП-ядра по кластерам только в `cpu-map`, в
    // MPIDR — до 16 в одном Aff1: по MPIDR кластер один (а по `cpu-map` было бы два) — значит,
    // `cpu-map` действительно не взят.
    Case {
        name: "mpidr-2-clusters",
        cpu: "max",
        smp: 8,
        clusters: 2,
        level: Some(IsaLevel::A2),
        append: "aid.cpumap=off",
        expect: &[
            ("hw", "cores", "8"),
            ("hw", "clusters", "1"),
            ("hw", "topo", "classic"),
            ("hw", "mixed_clusters", "0"),
            MMU_ON,
            EARLY_MMU,
            CALIBRATED,
            RECORDER,
            ("smp", "online", "8"),
            INIT_OK,
            OK,
        ],
        debug_only: true,
        ..BASE
    },
    // Перед перезапуском подтверждение сброса замещается отказом.
    // Держим буферы и снова берём тот же транспорт через devmgr.
    Case {
        name: "virtio-reset",
        cpu: "max",
        smp: 4,
        level: Some(IsaLevel::A2),
        gpu: true,
        net_pair: true,
        rng: true,
        debug_only: true,
        append: "aid.devmgr.test=1 aid.devmgr.stall=1",
        expect: &[
            ("@trusted-dma", "returned", "vrng"), ("@trusted-dma", "returned", "vnet"),
            ("@trusted-dma", "returned", "vgpu"), ("@devmgr-inventory", "reclaims", "4"),
            ("user", "text", "virtio-net передал 18 кадров в обе стороны через изолированный концентратор"),
            ("user", "text", "virtio-gpu показывает контрольный кадр"),
            ("user", "text", "virtio-rng проверен, устройство сброшено и повторно открыто"),
            INIT_OK, CAPS_CLEAN, PAGES_CLEAN, DMA_CLEAN, DMA_HELD_CLEAN,
            PORTS_CLEAN, MEMOBJS_CLEAN, DEVICES_CLEAN, OK,
        ],
        ..BASE
    },
    Case {
        name: "fat32-write",
        smp: 2,
        append: "aid.media_test=fat32",
        expect: &[
            ("@media", "format", "fat32"), ("@media", "remount", "1"),
            ("@file-clients", "synced", "2"), ("@file-clients", "cancelled", "1"),
            ("@file-remount", "verified", "8192"),
            ("@file-view","volume","fat32"), ("@file-view","volume","ram"),
            ("@pager-evict","readers","2"), ("@pager-evict","retry","1"),
            G4K, INIT_OK, CAPS_CLEAN, PAGES_CLEAN, PROCS_CLEAN, MEMOBJS_CLEAN,
            PORTS_CLEAN, DEVICES_CLEAN, OK,
        ],
        ..BASE
    },
    Case {
        name: "exfat-write",
        cpu: "max",
        smp: 4,
        level: Some(IsaLevel::A2),
        append: "aid.media_test=exfat",
        expect: &[
            ("@media", "format", "exfat"), ("@media", "remount", "1"),
            ("@file-clients", "synced", "2"), ("@file-clients", "cancelled", "1"),
            ("@file-remount", "verified", "8192"),
            ("@file-view","volume","exfat"), ("@file-view","volume","ram"),
            ("@pager-evict","readers","2"), ("@pager-evict","retry","1"),
            G16K, INIT_OK, CAPS_CLEAN, PAGES_CLEAN, PROCS_CLEAN, MEMOBJS_CLEAN,
            PORTS_CLEAN, DEVICES_CLEAN, OK,
        ],
        ..BASE
    },
    Case {
        name: "max-granule-4k",
        gpu: true,
        net_pair: true,
        rng: true,
        cpu: "max",
        smp: 2,
        level: Some(IsaLevel::A2),
        append: "aid.granule=4k aid.fat_test=1 aid.devmgr.test=1",
        expect: &[
            ("@driver-irq", "ack", "1"),
            ("@driver-events", "packets", "70"),
            ("@devmgr-inventory", "drivers", "4"),
            ("@devmgr-inventory", "reclaims", "4"),
            ("@devmgr-inventory", "replay", "denied"),
            ("user", "text", "virtio-net передал 18 кадров в обе стороны через изолированный концентратор"),
            ("user", "text", "block проверен на двух разделах с разными правами и повторной выдачей"),
            ("user", "text", "RAM-ФС проверена через ссылки, каналы и окно данных"),
            ("user", "text", "клиент RAM-ФС проверил каталоги, запись и удаление открытого файла"),
            ("user", "text", "FAT32 проверена через отдельный раздел и клиент файлов"),
            ("user", "text", "страницы файла FAT32 поставлены пейджером в другой процесс"),
            ("user", "text", "пейджер EL0 проверен на поставке кадров, записи и отмене"),
            ("user", "text", "virtio-gpu показывает контрольный кадр"),
            ("user", "text", "virtio-rng проверен, устройство сброшено и повторно открыто"),
            ("boot", "mode", "H"),
            MMU_ON,
            EARLY_MMU,
            CALIBRATED,
            RECORDER,
            G4K,
            ("mm", "va_bits", "48"),
            IRQ,
            TIMER_EL2,
            SMP_TEST,
            ("smp", "online", "2"),
            INIT_OK,
            INIT_SPOKE,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            MEMOBJS_CLEAN,
            POOLS_LIVE,
            POOLS_MONEY,
            POOLS_OBJS,
            POOLS_FRAMES,
            TRACE_WIRED,
            CHANNELS_CLEAN,
            TIMERS_CLEAN,
            RINGS_CLEAN,
            PORTS_CLEAN,
            SLEEPS_CLEAN,
            POLLS_CLEAN,
            DEVICES_CLEAN,
            BRK_OK,
            OK,
        ],
        ..BASE
    },
    Case {
        name: "n2-a2",
        cpu: "neoverse-n2",
        smp: 2,
        level: Some(IsaLevel::A2),
        // То же для векторов EL2 (режим H).
        append: "aid.errata=spec-unpriv",
        expect: &[
            ("mitigations", "bhb", "unmitigated"),
            ("boot", "mode", "H"),
            ("errata", "forced", "1"),
            ("hw", "sys_level", "A2"),
            MMU_ON,
            EARLY_MMU,
            CALIBRATED,
            RECORDER,
            G16K,
            IRQ,
            TIMER_EL2,
            TIMERS,
            TICKLESS,
            SMP_TEST,
            ("smp", "online", "2"),
            INIT_OK,
            INIT_SPOKE,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            MEMOBJS_CLEAN,
            POOLS_LIVE,
            POOLS_MONEY,
            POOLS_OBJS,
            POOLS_FRAMES,
            TRACE_WIRED,
            CHANNELS_CLEAN,
            TIMERS_CLEAN,
            RINGS_CLEAN,
            PORTS_CLEAN,
            SLEEPS_CLEAN,
            POLLS_CLEAN,
            DEVICES_CLEAN,
            BRK_OK,
            OK,
        ],
        ..BASE
    },
    Case {
        name: "a53-64-cores",
        smp: 64,
        expect: &[
            ("@workers", "prepared", "66"),
            ("@workers", "arrived", "66"),
            ("@workers", "missed_at", "0"),
            ("hw", "probed", "64"),
            ("smp", "online", "64"),
            SMP_TEST,
            ("selftest", "peers", "63"),
            NO_DROPS,
            MMU_ON,
            EARLY_MMU,
            CALIBRATED,
            RECORDER,
            INIT_OK,
            INIT_SPOKE,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            MEMOBJS_CLEAN,
            POOLS_LIVE,
            POOLS_MONEY,
            POOLS_OBJS,
            POOLS_FRAMES,
            TRACE_WIRED,
            CHANNELS_CLEAN,
            TIMERS_CLEAN,
            RINGS_CLEAN,
            PORTS_CLEAN,
            SLEEPS_CLEAN,
            POLLS_CLEAN,
            DEVICES_CLEAN,
            BRK_OK,
            OK,
        ],
        ..BASE
    },
    // Откат PCI_ATTACH возвращает оба окна. Второй кейс убирает верхнее окно из DT.
    Case {
        name: "pci-bar64",
        smp: 2,
        pci_bars: Some(PciBars::High),
        append: "aid.pci_test=bars",
        expect: &[
            ("user", "text", "pcid: ядро не приняло функцию — BAR и окно восстановлены"),
            ("user", "text", "PCI: BAR размером 8 ГиБ в верхнем окне"),
            G4K, INIT_OK, CAPS_CLEAN, PAGES_CLEAN, DEVICES_CLEAN, OK,
        ],
        ..BASE
    },
    Case {
        name: "pci-bar64-low",
        cpu: "max",
        smp: 2,
        pci_bars: Some(PciBars::Low),
        append: "aid.pci_test=bars",
        expect: &[
            ("user", "text", "pcid: ядро не приняло функцию — BAR и окно восстановлены"),
            ("user", "text", "PCI: 64-битный BAR в нижнем окне"),
            G16K, INIT_OK, CAPS_CLEAN, PAGES_CLEAN, DEVICES_CLEAN, OK,
        ],
        ..BASE
    },
    // У прямой загрузки оба порта изначально без номеров. На первой
    // вторичной шине работает edu, на второй — BAR0 и пара BAR2/3.
    Case {
        name: "pci-port-pair",
        cpu: "max",
        smp: 2,
        smmu: true,
        pci_port: Some(PciPort::EduAndBars),
        append: "aid.pci_test=ports",
        debug_only: true,
        expect: &[
            ("user", "text", "PCIe: конфликт отвергнут, окна и ACS восстановлены"),
            ("@pci-child", "rid", "256"), ("@pci-child", "rid", "512"),
            ("@pci-port", "bus", "1"), ("@pci-port", "bus", "2"),
            ("@pci-root", "functions", "2"), DMA_TESTED, G16K, INIT_OK,
            CAPS_CLEAN, PAGES_CLEAN, DMA_CLEAN, DMA_HELD_CLEAN, DEVICES_CLEAN, OK,
        ],
        ..BASE
    },
    Case {
        name: "pci-switch",
        cpu: "max",
        smp: 4,
        smmu: true,
        pci_port: Some(PciPort::Switch),
        debug_only: true,
        append: "aid.pci_tree_test=1 aid.pci_test=msix",
        expect: &[
            ("@pci-rollback","levels","5"), ("@pci-groups","branches","2"),
            ("@pci-groups","depth","5"), ("@pci-root","functions","5"),
            ("@pci-child","rid","1280"), ("@pci-child","rid","1536"),
            ("@pci-child","rid","1792"), ("@pci-child","rid","2048"),
            ("@pci-child","rid","2049"), ("@msix","events","2"),
            ("@msix","moves","4"), ("@msix","ring","2"), ("@msix","probes","8"),
            DMA_TESTED, G16K, INIT_OK, CAPS_CLEAN, PORTS_CLEAN, DMA_CLEAN,
            DMA_HELD_CLEAN, DEVICES_CLEAN, MEMOBJS_CLEAN, PAGES_CLEAN, OK,
        ],
        ..BASE
    },
    Case {
        name: "pci-switch-smmu-off",
        smp: 2,
        smmu: true,
        pci_port: Some(PciPort::Switch),
        append: "aid.smmu=off aid.pci_tree_test=off",
        expect: &[
            ("@pci-tree","isolated","1"), ("@pci-root","functions","0"),
            G4K, INIT_OK, CAPS_CLEAN, PORTS_CLEAN, DMA_CLEAN,
            DMA_HELD_CLEAN, DEVICES_CLEAN, MEMOBJS_CLEAN, PAGES_CLEAN, OK,
        ],
        ..BASE
    },
    Case {
        name: "uefi-pci-switch",
        cpu: "max",
        smp: 2,
        smmu: true,
        uefi: true,
        acpi: true,
        pci_port: Some(PciPort::Switch),
        append: "aid.pci_tree_test=firmware aid.pci_test=msix",
        expect: &[
            ("@pci-groups","branches","2"), ("@pci-groups","depth","5"),
            ("@pci-root","functions","6"), ("@pci-child","rid","1280"),
            ("@pci-child","rid","2049"), ("@msix","events","2"),
            ("@msix","moves","4"), ("@msix","ring","2"), ("@msix","probes","8"),
            DMA_TESTED, G16K, INIT_OK, CAPS_CLEAN, PORTS_CLEAN, DMA_CLEAN,
            DMA_HELD_CLEAN, DEVICES_CLEAN, MEMOBJS_CLEAN, PAGES_CLEAN, OK,
        ],
        ..BASE
    },
    // События 0 и 4 e1000e через одну ITT на два разных ЦП-ядра.
    Case {
        name: "gicv2m-blocked",
        cpu: "max",
        smp: 2,
        gic: 2,
        smmu: true,
        append: "aid.smmu=off",
        expect: &[
            ("v2m", "state", "blocked"),
            (
                "user",
                "text",
                "домены DMA: SMMU не запущена — функция за ней не взята",
            ),
            INIT_OK,
            DMA_CLEAN,
            DMA_HELD_CLEAN,
            DEVICES_CLEAN,
            PAGES_CLEAN,
            OK,
        ],
        ..BASE
    },
    Case {
        name: "gicv2m-edu-4k",
        cpu: "cortex-a72",
        smp: 2,
        gic: 2,
        smmu: true,
        append: "aid.granule=4k",
        selftest: "brk,frames,mem,irq,timers,smp,ports,smmu",
        expect: &[
            G4K,
            ("v2m", "state", "ready"),
            ("smmu", "granule", "4K"),
            ("smmu-poll", "enabled", "0"),
            ("irq-lines", "active", "3"),
            SMMU_TEST,
            DMA_TESTED,
            ("@dma-watch", "fresh", "1"),
            INIT_OK,
            DMA_CLEAN,
            DMA_HELD_CLEAN,
            DEVICES_CLEAN,
            PAGES_CLEAN,
            OK,
        ],
        ..BASE
    },
    Case {
        name: "gicv2m-msix-16k",
        cpu: "max",
        smp: 2,
        gic: 2,
        smmu: true,
        pci_port: Some(PciPort::Msix),
        append: "aid.granule=16k aid.pci_test=msix aid.v2m_test=1",
        selftest: "brk,frames,mem,irq,timers,smp,ports,smmu",
        expect: &[
            G16K,
            ("v2m", "state", "ready"),
            ("smmu", "granule", "4K"),
            ("smmu-poll", "enabled", "0"),
            ("irq-lines", "active", "3"),
            ("@pci-child", "rid", "256"),
            ("@msix", "moves", "4"),
            ("@msix", "ring", "2"),
            ("@msix", "probes", "8"),
            ("@v2m-exclusive", "busy", "3"),
            ("@v2m-exclusive", "reclaimed", "2"),
            ("@v2m-exclusive", "delivered", "2"),
            SMMU_TEST,
            DMA_TESTED,
            INIT_OK,
            DMA_CLEAN,
            DMA_HELD_CLEAN,
            DEVICES_CLEAN,
            MEMOBJS_CLEAN,
            PAGES_CLEAN,
            OK,
        ],
        ..BASE
    },
    Case {
        name: "pci-msix",
        cpu: "max",
        smp: 4,
        smmu: true,
        pci_port: Some(PciPort::Msix),
        append: "aid.pci_test=msix",
        selftest: "brk,frames,mem,irq,timers,smp,ports,smmu",
        expect: &[
            ("lpi", "targets", "4"), ("@pci-child", "rid", "256"),
            ("@pci-port", "bus", "1"), ("@msix", "events", "2"),
            ("@msix", "cpus", "2"), ("@msix", "reclaims", "1"),
            ("@msix", "moves", "4"), ("@msix", "ring", "2"), ("@msix", "probes", "8"),
            SMMU_TEST, DMA_TESTED, INIT_OK, CAPS_CLEAN, PORTS_CLEAN, DMA_CLEAN,
            DMA_HELD_CLEAN, DEVICES_CLEAN, MEMOBJS_CLEAN, PAGES_CLEAN, OK,
        ],
        ..BASE
    },
    Case {
        // На virt один ITS. Оставляем первый слот пустым и проводим
        // через следующий все пути от MAPC до снятия MSI-X.
        name: "its-second",
        cpu: "max",
        smp: 4,
        smmu: true,
        debug_only: true,
        pci_port: Some(PciPort::Msix),
        append: "aid.pci_test=msix aid.its_test=second",
        selftest: "brk,frames,mem,irq,timers,smp,ports,smmu,lpi",
        expect: &[
            ("its", "first", "1"),
            ("its", "count", "1"),
            ("lpi", "targets", "4"),
            ("selftest", "delivered", "4"),
            ("its-test", "allocated", "63"),
            ("its-test", "rollback", "ok"),
            ("@msix", "events", "2"),
            ("@msix", "cpus", "2"),
            ("@msix", "reclaims", "1"),
            ("@msix", "moves", "4"),
            ("@msix", "ring", "2"),
            ("@msix", "probes", "8"),
            SMMU_TEST,
            DMA_TESTED,
            INIT_OK,
            CAPS_CLEAN,
            PORTS_CLEAN,
            DMA_CLEAN,
            DMA_HELD_CLEAN,
            DEVICES_CLEAN,
            MEMOBJS_CLEAN,
            PAGES_CLEAN,
            OK,
        ],
        ..BASE
    },
    Case {
        name: "lpi-64",
        smp: 64,
        debug_only: true,
        selftest: "irq,lpi",
        service: Some(&run::SERVICE),
        expect: &[
            ("lpi", "targets", "64"), ("selftest", "delivered", "64"),
            ("its-test", "allocated", "63"), ("its-test", "rollback", "ok"),
            ("smp", "online", "64"), ("power", "op", "off"), OK,
        ],
        ..BASE
    },
    // У вторичной шины до запуска pcid тоже номер 0. Домен edu
    // самопроверки должен уступить место новому домену init (ADR 076).
    Case {
        name: "pci-port-nvme",
        cpu: "max",
        smp: 2,
        smmu: true,
        pci_port: Some(PciPort::Nvme),
        selftest: "brk,frames,mem,irq,timers,smp,ports,smmu",
        append: "aid.pci_test=nvme",
        expect: &[
            SMMU_TEST, ("selftest", "sid", "8"),
            ("@pci-child", "rid", "256"), ("@pci-port", "bus", "1"),
            ("@pci-root", "functions", "2"),
            ("user", "text", "PCIe: через окно порта прочитаны CAP и VS контроллера NVMe"),
            DMA_TESTED, G16K, INIT_OK, CAPS_CLEAN, PAGES_CLEAN, MEMOBJS_CLEAN,
            DMA_CLEAN, DMA_HELD_CLEAN, DEVICES_CLEAN, OK,
        ],
        ..BASE
    },
    Case {
        name: "pci-port-empty-first",
        smp: 2,
        smmu: true,
        pci_port: Some(PciPort::EmptyFirst),
        append: "aid.pci_test=empty-first",
        expect: &[
            ("user", "text", "PCIe: номер пустого порта передан соседу"),
            ("@pci-child", "rid", "256"), ("@pci-port", "bus", "1"),
            DMA_TESTED, G4K, INIT_OK, DMA_CLEAN, DMA_HELD_CLEAN, DEVICES_CLEAN, OK,
        ],
        ..BASE
    },
    Case {
        name: "pci-port-no-acs",
        smp: 2,
        smmu: true,
        pci_port: Some(PciPort::NoAcs),
        append: "aid.pci_test=no-acs",
        expect: &[
            ("@pci-acs", "port", "ioh3420"), ("@pci-acs", "present", "0"),
            ("user", "text", "PCIe: порт без ACS оставлен закрытым"),
            ("@pci-root", "functions", "0"), INIT_OK, DMA_CLEAN, DMA_HELD_CLEAN, DEVICES_CLEAN, OK,
        ],
        ..BASE
    },
    Case {
        name: "pci-port-smmu-off",
        smp: 2,
        smmu: true,
        pci_port: Some(PciPort::Edu),
        append: "aid.smmu=off aid.pci_test=no-domain",
        expect: &[
            ("user", "text", "PCIe: без SMMU функция за портом отвергнута"),
            ("@pci-root", "functions", "0"), INIT_OK, DMA_CLEAN, DMA_HELD_CLEAN, DEVICES_CLEAN, OK,
        ],
        ..BASE
    },
    // Несовместимая гранула. GBPA уже закрыл обход. Ни таблиц, ни IRQ домену не выдаётся.
    Case {
        name: "smmu-page-mismatch",
        cpu: "max",
        smp: 2,
        smmu: true,
        debug_only: true,
        append: "aid.granule=4k aid.smmu_test=16k-only",
        expect: &[
            G4K,
            ("smmu-page", "state", "blocked"),
            ("smmu-page", "k4", "0"),
            ("smmu-page", "k16", "1"),
            ("irq-lines", "held", "0"),
            ("irq-lines", "active", "3"),
            (
                "user",
                "text",
                "домены DMA: SMMU не запущена — функция за ней не взята",
            ),
            INIT_OK,
            DMA_CLEAN,
            DMA_HELD_CLEAN,
            DEVICES_CLEAN,
            PAGES_CLEAN,
            OK,
        ],
        ..BASE
    },
    Case {
        name: "smmu-small-page",
        cpu: "max",
        smp: 2,
        smmu: true,
        debug_only: true,
        selftest: "brk,frames,mem,irq,timers,smp,ports,smmu",
        append: "aid.granule=16k aid.smmu_test=4k-only",
        expect: &[
            G16K,
            ("smmu", "granule", "4K"),
            SMMU_TEST,
            DMA_TESTED,
            INIT_OK,
            DMA_CLEAN,
            DMA_HELD_CLEAN,
            DEVICES_CLEAN,
            PAGES_CLEAN,
            OK,
        ],
        ..BASE
    },
    // SMMUv3 (12.5): edu на PCIe делает DMA через домен ядра; init — как обычно, а DMA
    // устройств без домена заблокирован.
    Case {
        name: "smmu-edu",
        smp: 2,
        selftest: "brk,frames,mem,irq,timers,smp,ports,smmu",
        smmu: true,
        expect: &[
            ("@dma-watch", "targets", "2"),
            ("@dma-watch", "rebound", "1"),
            ("@dma-watch", "fresh", "1"),
            (
                "user",
                "text",
                "pcid: ядро не приняло функцию — BAR и окно восстановлены",
            ),
            SMMU_TEST,
            ("smmu", "two_level", "1"),
            ("smmu", "sid_bits", "16"),
            DMA_TESTED,
            MMU_ON,
            EARLY_MMU,
            CALIBRATED,
            RECORDER,
            INIT_OK,
            INIT_SPOKE,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            MEMOBJS_CLEAN,
            POOLS_LIVE,
            POOLS_MONEY,
            POOLS_OBJS,
            POOLS_FRAMES,
            TRACE_WIRED,
            PORTS_CLEAN,
            DMA_CLEAN,
            DMA_HELD_CLEAN,
            DEVICES_CLEAN,
            BRK_OK,
            OK,
        ],
        ..BASE
    },
    // Две функции edu в одном слоте с общим StreamID и DeviceID (маска RID 0xfff8, ADR 042):
    // пока одна взята, другая — BUSY; STE и таблица трансляции ITS одни на номер. Маску знает
    // только учёт ядра (`aid.pci_rid_mask` отладочного ядра; в release кейс пропускается):
    // QEMU транслирует по настоящему RID, так что проверяется учёт номеров, а не перезапись
    // STE/ITT в железе.
    Case {
        name: "smmu-second",
        smp: 2,
        smmu: true,
        debug_only: true,
        selftest: "brk,frames,mem,irq,timers,smp,ports,smmu",
        append: "aid.smmu_test=second",
        expect: &[
            ("smmu", "first", "1"),
            ("smmu", "count", "1"),
            ("@dma-watch", "targets", "2"),
            ("@dma-watch", "fresh", "1"),
            ("@dma-watch", "rebound", "1"),
            SMMU_TEST,
            DMA_TESTED,
            INIT_OK,
            PORTS_CLEAN,
            DEVICES_CLEAN,
            DMA_CLEAN,
            DMA_HELD_CLEAN,
            POOLS_FRAMES,
            PAGES_CLEAN,
            OK,
        ],
        ..BASE
    },
    Case {
        name: "smmu-shared-sid",
        smp: 2,
        selftest: "brk,frames,mem,irq,timers,smp,ports,smmu",
        smmu: true,
        edu_pair: true,
        debug_only: true,
        expect: &[
            (
                "user",
                "text",
                "общий StreamID: вторая функция edu взята только после первой",
            ),
            SMMU_TEST,
            DMA_TESTED,
            MMU_ON,
            EARLY_MMU,
            CALIBRATED,
            RECORDER,
            INIT_OK,
            INIT_SPOKE,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            MEMOBJS_CLEAN,
            POOLS_LIVE,
            POOLS_MONEY,
            POOLS_OBJS,
            POOLS_FRAMES,
            TRACE_WIRED,
            PORTS_CLEAN,
            DMA_CLEAN,
            DMA_HELD_CLEAN,
            DEVICES_CLEAN,
            BRK_OK,
            OK,
        ],
        ..BASE
    },
    // После включения CMDQ потеря подтверждения останова удерживает
    // все три блока. В обоих случаях функция остаётся недоступна.
    Case {
        name: "smmu-init-abort",
        smp: 2,
        smmu: true,
        debug_only: true,
        append: "aid.smmu_test=init-abort",
        expect: &[
            ("smmu-init", "held", "0"),
            ("irq-lines", "held", "0"),
            ("irq-lines", "active", "3"),
            ("smmu-init", "frames", "0"),
            ("smmu-init", "exact", "1"),
            (
                "user",
                "text",
                "домены DMA: SMMU не запущена — функция за ней не взята",
            ),
            INIT_OK,
            PAGES_CLEAN,
            DMA_CLEAN,
            DMA_HELD_CLEAN,
            DEVICES_CLEAN,
            POOLS_FRAMES,
            OK,
        ],
        ..BASE
    },
    Case {
        name: "smmu-init-hold",
        cpu: "max",
        smp: 2,
        smmu: true,
        debug_only: true,
        append: "aid.smmu_test=init-hold",
        expect: &[
            ("smmu-init", "held", "1"),
            ("irq-lines", "held", "2"),
            ("irq-lines", "active", "3"),
            ("smmu-init", "exact", "1"),
            G16K,
            (
                "user",
                "text",
                "домены DMA: SMMU не запущена — функция за ней не взята",
            ),
            INIT_OK,
            PAGES_CLEAN,
            DMA_CLEAN,
            DMA_HELD_CLEAN,
            DEVICES_CLEAN,
            POOLS_FRAMES,
            OK,
        ],
        ..BASE
    },
    // SMMU есть, но ядро её не ведёт (aid.smmu=off — как неудачный запуск): она в глобальном
    // «abort», а функцию за ней ядро не отдаёт — ни памяти, ни DMA.
    Case {
        name: "smmu-off",
        smp: 2,
        selftest: "brk,frames,mem,irq,timers,smp,ports",
        smmu: true,
        append: "aid.smmu=off",
        expect: &[
            (
                "user",
                "text",
                "домены DMA: SMMU не запущена — функция за ней не взята",
            ),
            MMU_ON,
            EARLY_MMU,
            CALIBRATED,
            RECORDER,
            INIT_OK,
            INIT_SPOKE,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            MEMOBJS_CLEAN,
            POOLS_LIVE,
            POOLS_MONEY,
            POOLS_OBJS,
            POOLS_FRAMES,
            TRACE_WIRED,
            PORTS_CLEAN,
            DMA_CLEAN,
            DMA_HELD_CLEAN,
            DEVICES_CLEAN,
            BRK_OK,
            OK,
        ],
        ..BASE
    },
    // Некогерентная платформа (aid.coherent=off, ADR 041): DMA устройствам не разрешается —
    // DMA_ADDR отказывает, драйверы консоли и диска не запускаются, образ не тронут.
    Case {
        name: "dma-noncoherent",
        rng: true,
        smp: 2,
        append: "aid.coherent=off",
        expect: &[
            (
                "user",
                "text",
                "устройства: DMA некогерентных устройств запрещён",
            ),
            (
                "user",
                "text",
                "консоль: DMA некогерентного устройства запрещён — драйвер не запущен",
            ),
            (
                "user",
                "text",
                "блочное устройство: DMA некогерентного устройства запрещён — драйвер не запущен",
            ),
            ("user", "text", "virtio-rng без когерентного DMA отклонён"),
            MMU_ON,
            EARLY_MMU,
            CALIBRATED,
            RECORDER,
            INIT_OK,
            INIT_SPOKE,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            MEMOBJS_CLEAN,
            POOLS_LIVE,
            POOLS_MONEY,
            POOLS_OBJS,
            POOLS_FRAMES,
            TRACE_WIRED,
            PORTS_CLEAN,
            DMA_CLEAN,
            DMA_HELD_CLEAN,
            DEVICES_CLEAN,
            BRK_OK,
            OK,
        ],
        ..BASE
    },
    // Митигация Spectre-BHB/v2 на cortex-a72 (AUD3-01): без эрраты `_su` — цикл из 8 ветвлений
    // на входе из EL0 (таблица 1 бюллетеня Arm); QEMU `SMCCC_ARCH_WORKAROUND_1` не подтверждает
    // — v2 без прошивки остаётся незакрытым, и журнал это говорит.
    Case {
        name: "a72-bhb",
        cpu: "cortex-a72",
        smp: 2,
        expect: &[
            ("mitigations", "entry", "loop8"),
            ("mitigations", "v2", "unmitigated"),
            MMU_ON,
            INIT_OK,
            INIT_SPOKE,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            POOLS_FRAMES,
            OK,
        ],
        ..BASE
    },
    Case {
        name: "smp-stack-fail-4k",
        append: "aid.smp_fail=stack:2",
        order: &["smp-rollback", "smp-plan", "smp"],
        expect: &[
            G4K, ("smp-rollback", "index", "2"),
            ("smp-rollback", "stage", "stack"),
            ("smp-rollback", "returned", "0"),
            ("smp-plan", "prepared", "2"), ("smp-plan", "refused", "1"),
            ("smp", "online", "3"), ("smp", "failed", "1"), ("smp", "held", "0"),
            ("selftest", "delivered", "3"), ("selftest", "peers", "2"),
            ("power", "op", "off"), OK,
        ],
        ..STACK_FAILURE
    },
    Case {
        name: "smp-spare-fail-4k",
        append: "aid.smp_fail=spare:1",
        order: &["smp-rollback", "smp-plan", "smp"],
        expect: &[
            G4K, ("smp-rollback", "index", "1"),
            ("smp-rollback", "stage", "spare"),
            ("smp-rollback", "returned", "16"),
            ("smp-plan", "prepared", "2"), ("smp-plan", "refused", "1"),
            ("smp", "online", "3"), ("smp", "failed", "1"), ("smp", "held", "0"),
            ("selftest", "delivered", "3"), ("selftest", "peers", "2"),
            ("power", "op", "off"), OK,
        ],
        ..STACK_FAILURE
    },
    Case {
        name: "smp-data-fail-16k",
        cpu: "max",
        append: "aid.smp_fail=data:2",
        order: &["smp-rollback", "smp-plan", "smp"],
        expect: &[
            G16K, ("smp-rollback", "index", "2"),
            ("smp-rollback", "stage", "data"),
            ("smp-rollback", "returned", "5"),
            ("smp-plan", "prepared", "2"), ("smp-plan", "refused", "1"),
            ("smp", "online", "3"), ("smp", "failed", "1"), ("smp", "held", "0"),
            ("selftest", "delivered", "3"), ("selftest", "peers", "2"),
            ("power", "op", "off"), OK,
        ],
        ..STACK_FAILURE
    },
    Case {
        name: "smp-map-fail-4k",
        append: "aid.smp_fail=map:1",
        order: &["smp-rollback", "smp-plan", "smp"],
        expect: &[
            G4K, ("smp-rollback", "index", "1"),
            ("smp-rollback", "stage", "map"),
            ("smp-tables", "reserved", "3"), ("smp-tables", "kept", "0"),
            ("smp-plan", "prepared", "2"), ("smp-plan", "refused", "1"),
            ("smp", "online", "3"), ("smp", "failed", "1"), ("smp", "held", "0"),
            ("selftest", "delivered", "3"), ("selftest", "peers", "2"),
            ("power", "op", "off"), OK,
        ],
        ..STACK_FAILURE
    },
    Case {
        name: "smp-map-fail-16k",
        cpu: "max",
        append: "aid.smp_fail=map:1",
        order: &["smp-rollback", "smp-plan", "smp"],
        expect: &[
            G16K, ("smp-rollback", "index", "1"),
            ("smp-rollback", "stage", "map"),
            ("smp-tables", "reserved", "2"), ("smp-tables", "kept", "0"),
            ("smp-plan", "prepared", "2"), ("smp-plan", "refused", "1"),
            ("smp", "online", "3"), ("smp", "failed", "1"), ("smp", "held", "0"),
            ("selftest", "delivered", "3"), ("selftest", "peers", "2"),
            ("power", "op", "off"), OK,
        ],
        ..STACK_FAILURE
    },
    // Опоздавшее вторичное ЦП-ядро (AUD2-03): отладочное ядро задерживает вход ЦП-ядра 1 на
    // 1,5 с (`aid.smp_delay=1`) — загрузочное его не дождалось, остальные запущены со своими
    // блоками параметров, опоздавшее паркуется, паники нет. Режим службы: проверки init
    // считают ЦП-ядра в сети подряд.
    Case {
        name: "smp-late-core",
        smp: 4,
        service: Some(&run::SERVICE),
        append: "aid.smp_delay=1",
        debug_only: true,
        expect: &[
            ("smp-plan", "prepared", "3"),
            ("smp-plan", "refused", "0"),
            ("smp", "failed", "1"),
            ("smp", "held", "1"),
            ("smp-late", "index", "1"),
            MMU_ON,
            ("power", "op", "off"),
            OK,
        ],
        ..BASE
    },
    // Линии прерываний из DT (AUD2-01): отладочное ядро даёт второму транспорту virtio-mmio
    // SPI первого (`aid.spi_alias=1`, как DT с двумя узлами на одной линии) — второе устройство
    // драйверам не отдаётся, первое и остальные работают.
    Case {
        name: "irq-conflict",
        smp: 2,
        append: "aid.spi_alias=1",
        expect: &[
            ("irq-conflict", "base", "0xa000200"),
            ("devices", "count", "33"),
            MMU_ON,
            INIT_OK,
            INIT_SPOKE,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            POOLS_FRAMES,
            DEVICES_CLEAN,
            OK,
        ],
        ..BASE
    },
    // Путь платы (Orange Pi 6 Plus, CIX P1): прошивка EDK2 в режиме Device Tree, aid-boot с
    // ESP, BootInfo с картой памяти UEFI.
    Case {
        name: "uefi-dt",
        cpu: "max",
        level: Some(IsaLevel::A2),
        uefi: true,
        // Из init принудительно завершаем по очереди оба драйвера Э5.
        keyboard: Some(Keyboard::Virtio),
        append: "aid.kbd_test=1",
        expect: &[
            ("proc-spawn", "name", "kbd"),
            ("proc-spawn", "name", "fbterm"),
            ("handoff", "kind", "uefi"),
            FB_ON,
            MMU_ON,
            EARLY_MMU,
            CALIBRATED,
            RECORDER,
            KASLR_ON,
            SMP_TEST,
            INIT_OK,
            INIT_SPOKE,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            MEMOBJS_CLEAN,
            POOLS_LIVE,
            POOLS_MONEY,
            POOLS_OBJS,
            POOLS_FRAMES,
            TRACE_WIRED,
            CHANNELS_CLEAN,
            TIMERS_CLEAN,
            RINGS_CLEAN,
            PORTS_CLEAN,
            SLEEPS_CLEAN,
            POLLS_CLEAN,
            DEVICES_CLEAN,
            BRK_OK,
            OK,
        ],
        ..BASE
    },
    // Э5. После принудительного завершения usbkbd домен и MSI должны
    // освободиться до повторного взятия того же контроллера.
    Case {
        name: "uefi-usb-restart",
        cpu: "max",
        smp: 2,
        uefi: true,
        smmu: true,
        keyboard: Some(Keyboard::Usb),
        append: "aid.kbd_test=1 aid.granule=4k",
        expect: &[
            ("user", "text", "PCI: регистр версии xHCI прочитан выше 4 ГиБ"),
            FB_ON, ("proc-spawn", "name", "usbkbd"), ("proc-spawn", "name", "fbterm"),
            ("smmu", "two_level", "1"), DMA_TESTED, INIT_OK,
            CAPS_CLEAN, THREADS_CLEAN, PROCS_CLEAN, PAGES_CLEAN, MEMOBJS_CLEAN,
            POOLS_LIVE, POOLS_MONEY, POOLS_OBJS, POOLS_FRAMES, CHANNELS_CLEAN,
            DMA_CLEAN, DMA_HELD_CLEAN, DEVICES_CLEAN, PORTS_CLEAN, OK,
        ],
        ..BASE
    },
    // Снимем с домена одно окно xHCI после готовности. Две
    // независимые цели, старый ключ и перезапуск с новой картой.
    Case {
        name: "uefi-usb-dma-watch",
        cpu: "max",
        smp: 4,
        uefi: true,
        acpi: true,
        smmu: true,
        keyboard: Some(Keyboard::Usb),
        pci_port: Some(PciPort::UsbMsix),
        debug_only: true,
        append: "aid.kbd_test=1 aid.usb_dma_probe=1",
        expect: &[
            ("@usb-watch", "fault", "1"), ("@usb-dma", "driver", "1"),
            ("@usb-dma", "supervisor", "1"), ("@usb-dma", "unmapped", "1"),
            ("@usb-irq", "mode", "msix"), ("@dma-watch", "fresh", "1"),
            FB_ON, ("proc-spawn", "name", "usbkbd"), DMA_TESTED, INIT_OK,
            CAPS_CLEAN, PAGES_CLEAN, PORTS_CLEAN, DMA_CLEAN, DMA_HELD_CLEAN, DEVICES_CLEAN, OK,
        ],
        ..BASE
    },
    // Обычный драйвер xHCI с MSI и с единственным механизмом MSI-X.
    Case {
        name: "uefi-usb-msix",
        cpu: "max",
        smp: 2,
        uefi: true,
        acpi: true,
        smmu: true,
        keyboard: Some(Keyboard::Usb),
        pci_port: Some(PciPort::UsbMsix),
        append: "aid.kbd_test=1",
        expect: &[
            ("@usb-irq", "mode", "msix"), ("@usb-irq", "delivered", "1"),
            ("user", "text", "PCIe: xHCI доступен в 32-битном окне порта"),
            ("@pci-port", "bus", "1"), FB_ON, ("proc-spawn", "name", "usbkbd"),
            ("proc-spawn", "name", "fbterm"), DMA_TESTED, INIT_OK, CAPS_CLEAN,
            PAGES_CLEAN, PORTS_CLEAN, DMA_CLEAN, DMA_HELD_CLEAN, DEVICES_CLEAN, OK,
        ],
        ..BASE
    },
    Case {
        name: "uefi-usb-port-restart",
        cpu: "max",
        smp: 2,
        uefi: true,
        acpi: true,
        smmu: true,
        keyboard: Some(Keyboard::Usb),
        pci_port: Some(PciPort::Usb),
        append: "aid.kbd_test=1",
        expect: &[
            ("user", "text", "PCIe: xHCI доступен в 32-битном окне порта"),
            ("@pci-port", "bus", "1"), FB_ON, ("proc-spawn", "name", "usbkbd"),
            ("proc-spawn", "name", "fbterm"), DMA_TESTED, INIT_OK, CAPS_CLEAN,
            PAGES_CLEAN, PORTS_CLEAN, DMA_CLEAN, DMA_HELD_CLEAN, DEVICES_CLEAN, OK,
        ],
        ..BASE
    },
    Case {
        name: "uefi-usb-no-smmu",
        smp: 2,
        uefi: true,
        keyboard: Some(Keyboard::Usb),
        append: "aid.kbd_test=no-smmu",
        expect: &[
            FB_ON, ("user", "text", "USB: отказ без домена SMMU проверен"), INIT_OK,
            ("user", "text", "PCIe: без домена и права Dma привязка MSI отклонена"),
            CAPS_CLEAN, THREADS_CLEAN, PROCS_CLEAN, PAGES_CLEAN, MEMOBJS_CLEAN,
            DMA_CLEAN, DMA_HELD_CLEAN, DEVICES_CLEAN, PORTS_CLEAN, OK,
        ],
        ..BASE
    },
    // Загрузка из таблиц ACPI без SMMU. Мост PCIe с прямыми маршрутами в ITS,
    // UART и 32 транспорта virtio-mmio из DSDT.
    Case {
        name: "uefi-acpi",
        cpu: "max",
        level: Some(IsaLevel::A2),
        uefi: true,
        acpi: true,
        expect: &[
            ("handoff", "kind", "uefi"),
            FB_ON,
            // Дерево — из моста ACPI → DT (OEM таблиц QEMU), а не от прошивки.
            ("platform", "model", "ACPI: BOCHS BXPC"),
            // Топология — из PPTT, ITS — из MADT (ADR 051).
            ("hw", "topo", "cpu-map"),
            ("platform", "its", "0x8080000"),
            ("devices", "count", "34"),
            ("user", "text", "устройства: virtio-mmio 32, консолей 1"),
            DEVICES_CLEAN,
            MMU_ON,
            EARLY_MMU,
            CALIBRATED,
            RECORDER,
            SMP_TEST,
            INIT_OK,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            BRK_OK,
            OK,
        ],
        ..BASE
    },
    // Полный путь через DSDT, MCFG, IORT и SRAT. Пропущенный драйвер или самотест
    // не должен давать успешный результат даже при выходе init с кодом 0.
    Case {
        name: "uefi-acpi-smmu-numa",
        rng: true,
        cpu: "max",
        level: Some(IsaLevel::A2),
        uefi: true,
        acpi: true,
        smmu: true,
        numa: 2,
        selftest: "brk,frames,mem,irq,timers,smp,ports,smmu",
        expect: &[
            ("handoff", "kind", "uefi"),
            ("platform", "model", "ACPI: BOCHS BXPC"),
            ("hw", "topo", "cpu-map"),
            ("numa", "cpus", "4"),
            ("numa", "cpu_domains", "2"),
            ("numa", "ram_ranges", "2"),
            ("user", "text", "virtio-rng проверен, устройство сброшено и повторно открыто"),
            ("user", "text", "vrng получил короткий ответ устройства"),
            ("devices", "count", "34"),
            ("smmu", "two_level", "1"),
            SMMU_TEST, DMA_TESTED, MMU_ON, SMP_TEST, INIT_OK,
            CAPS_CLEAN, THREADS_CLEAN, PROCS_CLEAN, PAGES_CLEAN, MEMOBJS_CLEAN,
            POOLS_LIVE, POOLS_MONEY, POOLS_OBJS, POOLS_FRAMES, TRACE_WIRED,
            DMA_CLEAN, DMA_HELD_CLEAN, DEVICES_CLEAN, OK,
        ],
        ..BASE
    },
    // Хост с нумерацией от EDK2 и загрузочным диском на корневой шине.
    Case {
        name: "uefi-acpi-pci-port",
        cpu: "max",
        smp: 2,
        uefi: true,
        acpi: true,
        smmu: true,
        pci_port: Some(PciPort::Edu),
        append: "aid.granule=4k",
        expect: &[
            ("platform", "model", "ACPI: BOCHS BXPC"), ("@pci-root", "functions", "2"),
            ("@pci-port", "bus", "1"), ("@pci-child", "rid", "256"),
            FB_ON, G4K, DMA_TESTED, INIT_OK, PAGES_CLEAN, DMA_CLEAN, DMA_HELD_CLEAN, DEVICES_CLEAN, OK,
        ],
        ..BASE
    },
    // Вся проверка DMA и MSI идёт на шине c1, RID = StreamID = 0xc100.
    // Укороченная до 14 бит таблица SMMU этого потока не содержит.
    Case {
        name: "uefi-acpi-pci-high-bus",
        cpu: "max",
        smp: 2,
        uefi: true,
        acpi: true,
        smmu: true,
        pci_port: Some(PciPort::HighBus),
        expect: &[
            ("platform", "model", "ACPI: BOCHS BXPC"), ("smmu", "sid_bits", "16"),
            ("@pci-child", "rid", "49408"), ("@pci-port", "bus", "193"),
            DMA_TESTED, G16K, INIT_OK, PAGES_CLEAN, DMA_CLEAN, DMA_HELD_CLEAN, DEVICES_CLEAN, OK,
        ],
        ..BASE
    },
    // Успешный выход init возможен и при пропуске edu. Проверяем его
    // отдельно в ядре до запуска init и в EL0 после обхода всех корней.
    Case {
        name: "uefi-acpi-pci-roots",
        selftest: "brk,frames,mem,irq,timers,smp,ports,smmu",
        append: "aid.pci_test=queue",
        expect: &[
            ("platform", "model", "ACPI: BOCHS BXPC"),
            ("devices", "count", "37"),
            ("@pci-root", "bus", "192"), ("@pci-root", "bus", "96"),
            ("@pci-root", "bus", "48"), ("@pci-root", "bus", "0"),
            ("@pci-root", "functions", "19"),
            ("@pci-port", "bus", "193"), ("@pci-port", "bus", "97"), ("@pci-port", "bus", "49"),
            ("user", "text", "pcid: отчёт передан после WRITABLE"),
            SMMU_TEST, DMA_TESTED, INIT_OK, CAPS_CLEAN, THREADS_CLEAN, PROCS_CLEAN,
            PAGES_CLEAN, CHANNELS_CLEAN, PORTS_CLEAN, DMA_CLEAN, DMA_HELD_CLEAN, DEVICES_CLEAN, OK,
        ],
        ..FOUR_ROOTS
    },
    // Загрузка с внешнего носителя без дополнительной периферии QEMU.
    Case {
        name: "uefi-standalone",
        cpu: "max",
        level: Some(IsaLevel::A2),
        smp: 12,
        uefi: true,
        transports: Transports::Empty,
        append: "aid.pci=observe",
        expect: &[
            ("pci-observe", "state", "unavailable"),
            ("pci-observe", "listed", "0"),
            ("stack-bsp", "size", "65536"),
            ("smp", "online", "12"),
            ("@workers", "arrived", "14"),
            ("handoff", "kind", "uefi"),
            ("@vcon", "state", "absent"),
            ("@vcon", "transports", "empty"),
            ("user", "text", "устройства: virtio-mmio 32, консолей 0"),
            FB_ON,
            MMU_ON,
            CALIBRATED,
            SMP_TEST,
            INIT_OK,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            DEVICES_CLEAN,
            OK,
        ],
        ..BASE
    },
    // Тот же случай, но требование консоли обязано дать ошибку и в LOG.TXT.
    Case {
        name: "uefi-missing-console",
        cpu: "max",
        level: Some(IsaLevel::A2),
        smp: 2,
        uefi: true,
        transports: Transports::MissingConsole,
        esp_log: true,
        append: "aid.log=esp aid.require_vcon=1",
        expect: &[
            ("handoff", "kind", "uefi"),
            ("@vcon", "transports", "empty"),
            ("init", "exit", "1"),
            ("done", "status", "init-failed"),
            ("done", "code", "1"),
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            DEVICES_CLEAN,
        ],
        ..BASE
    },
    // Журнал на томе загрузки (`aid.log=esp`). После тёплой перезагрузки ядра
    // aid-boot сохраняет вывод в AID/LOG.TXT и выключает машину.
    Case {
        name: "uefi-pci-observe",
        cpu: "max",
        level: Some(IsaLevel::A2),
        uefi: true,
        acpi: true,
        esp_log: true,
        smmu: true,
        transports: Transports::Empty,
        append: "aid.log=esp aid.pci=observe",
        expect: &[
            ("handoff", "kind", "uefi"),
            ("platform", "model", "ACPI: BOCHS BXPC"),
            ("smmu-unit", "state", "firmware"),
            ("pci-compare", "ids", "0x11e81234"),
            ("pci-observe", "state", "matched"),
            ("pci-observe", "different", "0"),
            ("pci-observe", "skipped", "0"),
            ("user", "text", "шина PCI: моста нет — пропуск"),
            INIT_OK,
            PAGES_CLEAN,
            CAPS_CLEAN,
            DEVICES_CLEAN,
            OK,
        ],
        ..BASE
    },
    Case {
        name: "uefi-platform",
        cpu: "max",
        level: Some(IsaLevel::A2),
        uefi: true,
        acpi: true,
        esp_log: true,
        smmu: true,
        // На virt нет подтверждённого сторожа Sky1. Никаких обращений
        // по его адресу при одной лишь опции быть не должно.
        append: "aid.log=esp aid.sbsa=120",
        selftest: "brk,frames,mem,irq,timers,smp,ports,smmu",
        expect: &[
            ("handoff", "kind", "uefi"),
            ("platform", "model", "ACPI: BOCHS BXPC"),
            ("bootwatch", "state", "unavailable"),
            SMMU_TEST,
            DMA_TESTED,
            INIT_OK,
            PAGES_CLEAN,
            OK,
        ],
        ..BASE
    },
    Case {
        name: "uefi-log",
        cpu: "max",
        level: Some(IsaLevel::A2),
        uefi: true,
        esp_log: true,
        append: "aid.log=esp",
        expect: &[
            ("handoff", "kind", "uefi"),
            FB_ON,
            MMU_ON,
            EARLY_MMU,
            CALIBRATED,
            RECORDER,
            INIT_OK,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            BRK_OK,
            OK,
        ],
        ..BASE
    },
    // Размещение журнала на ОЗУ выше границ (буфер ниже 3 ГиБ, участки ниже 4/8 ГиБ и у
    // вершины): 6 ГиБ — ОЗУ 1–7 ГиБ. Сначала цепочка проверки ОЗУ без ядра (тёплый и холодный
    // сброс UEFI, SYSTEM_RESET2/SYSTEM_RESET PSCI из загрузчика), затем ядро с журналом.
    Case {
        name: "uefi-ramtest-6g",
        cpu: "max",
        level: Some(IsaLevel::A2),
        smp: 2,
        uefi: true,
        esp_log: true,
        ramtest: true,
        mem_mib: 6144,
        append: "aid.log=esp aid.ramtest=1",
        expect: &[("handoff", "kind", "uefi"), MMU_ON, EARLY_MMU, CALIBRATED, RECORDER, INIT_OK, OK],
        ..BASE
    },
    // Журнал QR-кодами на экране (ramfb): aidctl снимает экран монитором QEMU, собирает журнал
    // `tools/qrlog.py` и сверяет его с выводом ядра в порт.
    Case {
        name: "uefi-qr",
        cpu: "max",
        level: Some(IsaLevel::A2),
        smp: 2,
        uefi: true,
        esp_log: true,
        qr: true,
        append: "aid.log=esp aid.qr=1",
        expect: &[("handoff", "kind", "uefi"), FB_ON, MMU_ON, EARLY_MMU, CALIBRATED, RECORDER, INIT_OK, OK],
        ..BASE
    },
    // Паника на плате без ввода (ADR 060): аварийная сводка — и в журнале, собранном из QR.
    Case {
        name: "uefi-qr-diag",
        cpu: "max",
        level: Some(IsaLevel::A2),
        smp: 2,
        uefi: true,
        esp_log: true,
        qr: true,
        selftest: "panic",
        append: "aid.log=esp aid.qr=1",
        expect: &[("handoff", "kind", "uefi"), ("diag", "event", "end"), ("done", "status", "panic")],
        qr_expect: &[
            ("panic", "msg", "самопроверка: намеренная паника"),
            ("diag", "event", "begin"),
            ("diag", "section", "cpu"),
            ("diag", "section", "mem"),
            ("diag", "state", "stopped"),
            ("diag", "event", "end"),
            ("done", "status", "panic"),
        ],
        ..BASE
    },
    // Отчёт монитора с платы без ввода (ADR 061, критерий приёмки Э2): параметры — в
    // `\AID\CMDLINE.TXT`, как на плате; init в режиме службы запускает `mon` до консоли, отчёт идёт
    // в журнал, систему выключает сам `mon`, журнал — QR-кодами на экране (ADR 049). Сверка — по
    // журналу, собранному из QR.
    Case {
        name: "uefi-qr-mon",
        cpu: "max",
        level: Some(IsaLevel::A2),
        smp: 2,
        uefi: true,
        esp_log: true,
        qr: true,
        service: Some(&run::SERVICE_MON),
        append: "aid.log=esp aid.qr=1 aid.mon=all aid.mon.then=off",
        expect: &[("handoff", "kind", "uefi"), ("proc-spawn", "name", "mon"), ("power", "op", "off"), OK],
        qr_expect: &[
            ("proc-spawn", "name", "mon"),
            ("user", "name", "mon"),
            ("power", "op", "off"),
            ("done", "status", "ok"),
        ],
        ..BASE
    },
    Case {
        name: "kaslr-off",
        smp: 1,
        append: "aid.kaslr=0",
        expect: &[
            MMU_ON,
            EARLY_MMU,
            CALIBRATED,
            RECORDER,
            ("mm", "kaslr", "off"),
            ("mm", "offset", "0x0"),
            ("mm", "kva", "0xffffc00000000000"),
            SMP_TEST,
            ("smp", "online", "1"),
            INIT_OK,
            INIT_SPOKE,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            MEMOBJS_CLEAN,
            POOLS_LIVE,
            POOLS_MONEY,
            POOLS_OBJS,
            POOLS_FRAMES,
            TRACE_WIRED,
            CHANNELS_CLEAN,
            TIMERS_CLEAN,
            RINGS_CLEAN,
            PORTS_CLEAN,
            SLEEPS_CLEAN,
            POLLS_CLEAN,
            DEVICES_CLEAN,
            BRK_OK,
            OK,
        ],
        ..BASE
    },
    Case {
        name: "panic-backtrace",
        smp: 1,
        selftest: "panic",
        expect: &[
            ("panic", "msg", "самопроверка: намеренная паника"),
            ("done", "status", "panic"),
        ],
        crash_symbol: Some("selftest_panic"),
        ..BASE
    },
    // Аварийная сводка (ADR 060): после бэктрейса — разделы снимка строками `@aid:diag`, затем
    // хвост самописца и итог; второе ЦП-ядро получило «стоп» и остановилось.
    Case {
        name: "panic-diag",
        smp: 2,
        selftest: "panic",
        expect: &[
            ("panic", "msg", "самопроверка: намеренная паника"),
            ("diag", "event", "begin"),
            ("diag", "section", "sys"),
            ("diag", "section", "cpu"),
            ("diag", "section", "mem"),
            ("diag", "section", "obj"),
            ("diag", "section", "irq"),
            ("diag", "section", "dev"),
            ("diag", "state", "stopped"),
            ("diag", "owner", "stop"),
            ("diag", "event", "end"),
            ("diag", "busy", "0"),
            ("done", "status", "panic"),
        ],
        order: &["panic", "bt", "diag", "trace", "done"],
        ..BASE
    },
    // Сводка при занятой блокировке (ADR 060): ЦП-ядро 1 держит кадры с маской IRQ — сводка не
    // виснет, разделы на этой блокировке — `busy`, ЦП-ядро 1 на «стоп» не ответило.
    Case {
        name: "deadlock-diag",
        smp: 2,
        selftest: "diagbusy",
        expect: &[
            ("panic", "msg", "самопроверка: паника при занятых кадрах (ЦП-ядро 1)"),
            ("diag", "event", "busy"),
            ("diag", "section", "mem"),
            ("diag", "state", "running"),
            ("diag", "event", "end"),
            ("done", "status", "panic"),
        ],
        order: &["panic", "diag", "done"],
        ..BASE
    },
    // Паника посреди сводки (ADR 060): сводка брошена, отчёт доходит до хвоста самописца и итога.
    Case {
        name: "diag-abort",
        smp: 2,
        selftest: "diagabort",
        expect: &[
            ("panic", "msg", "самопроверка: паника перед сводкой"),
            ("diag", "event", "abort"),
            ("diag", "msg", "самопроверка: паника в аварийной сводке"),
            ("done", "status", "panic"),
        ],
        order: &["panic", "bt", "diag", "trace", "done"],
        ..BASE
    },
    Case {
        name: "serror-el0",
        debug_only: true,
        selftest: "serror",
        smp: 2,
        expect: &[
            ("injection", "input", "synthetic"),
            ("exception", "class", "SError"),
            ("exception", "vector", "11"),
            ("exception", "ec", "0x2f"),
            ("exception", "origin", "unknown"),
            ("done", "status", "panic"),
        ],
        order: &["injection", "exception", "bt", "diag", "done"],
        ..BASE
    },
    Case {
        name: "stack-end-check",
        smp: 1,
        selftest: "stackend",
        expect: &[
            (
                "panic",
                "msg",
                "стек ядра этого ЦП-ядра исчерпан: метка конца стёрта — переполнение",
            ),
            ("done", "status", "panic"),
        ],
        crash_symbol: Some("check_stack_end"),
        ..BASE
    },
    // Защитная страница стека (ADR 039): запись под стеком ЦП-ядра — отказ, вход исключения
    // видит переполнение, отчёт идёт с запасного стека, сбойная инструкция — в бэктрейсе.
    Case {
        name: "stack-guard",
        smp: 1,
        selftest: "stackguard",
        expect: &[
            (
                "panic",
                "msg",
                "стек ядра переполнен: указатель стека в защитной странице",
            ),
            ("done", "status", "panic"),
        ],
        crash_symbol: Some("overflow_stack_at"),
        ..BASE
    },
    // То же на вторичном ЦП-ядре: его стек — в окне стеков, запасной — из кадров; просьба
    // `StackProbe` переполняет стек в обработчике прерывания.
    Case {
        name: "stack-guard-smp",
        smp: 2,
        selftest: "stackguard",
        expect: &[
            (
                "panic",
                "msg",
                "стек ядра переполнен: указатель стека в защитной странице",
            ),
            ("panic", "core", "0x1"),
            // Хвост самописца — первым у паникующего ЦП-ядра: там звонки калибровки и просьбы.
            ("trace", "core", "1"),
            ("trace", "ev", "irq.enter"),
            RECORDER,
            ("done", "status", "panic"),
        ],
        crash_symbol: Some("overflow_stack_at"),
        ..BASE
    },
    Case {
        name: "stack-guard-smp-16k",
        cpu: "max",
        smp: 2,
        selftest: "stackguard",
        expect: &[
            G16K, ("smp-plan", "guards", "1"),
            ("panic", "msg", "стек ядра переполнен: указатель стека в защитной странице"),
            ("panic", "core", "0x1"), ("trace", "core", "1"),
            ("trace", "ev", "irq.enter"), RECORDER, ("done", "status", "panic"),
        ],
        crash_symbol: Some("overflow_stack_at"),
        ..BASE
    },
    // Калибровка ЦП-ядер под `-icount` (ADR 052, 052a): время гостя — инструкция за наносекунду,
    // замер без шума (`noise=0/0/0/0/0/0`), но нефизичный (FMA не медленнее сложения, L1 — такт):
    // такты PMU признаны подозрительными, и неправдоподобный замер в классы не идёт — классы по
    // декларации (`reason=implausible`). Сама классификация — хост-тесты `aid_hwgraph::calib`
    // (и на числах платы). Режим службы: проверки init рассчитаны на параллельное исполнение
    // ЦП-ядер (граница прохода опроса кольца), а `-icount` исполняет их по очереди.
    Case {
        name: "calib-icount",
        cpu: "cortex-a76",
        smp: 4,
        clusters: 2,
        icount: true,
        service: Some(&run::SERVICE),
        expect: &[
            MMU_ON,
            EARLY_MMU,
            CALIBRATED,
            RECORDER,
            ("hwmodel", "source", "declared"),
            ("hwmodel", "reason", "implausible"),
            ("hwmodel", "classes", "1"),
            ("hwmodel", "implausible", "4"),
            ("calib", "pmu", "suspect"),
            ("calib", "clock", "pmu"),
            ("calib", "noise", "0/0/0/0/0/0"),
            ("power", "op", "off"),
            OK,
        ],
        ..BASE
    },
    // Путь без описанного PMU (ADR 052a): `aid.pmu=off` — PMU не трогается, часы замера —
    // цепочка зависимых сложений. Под `-icount` загрузка из L1 выходит за такт — неправдоподобно,
    // классы по декларации, но путь — тот.
    Case {
        name: "calib-icount-nopmu",
        cpu: "cortex-a76",
        smp: 2,
        icount: true,
        append: "aid.pmu=off",
        service: Some(&run::SERVICE),
        expect: &[
            CALIBRATED,
            ("calib", "pmu", "undescribed"),
            ("calib", "clock", "chain"),
            ("calib", "noise", "0/0/0/0/0/0"),
            ("hwmodel", "source", "declared"),
            ("hwmodel", "reason", "implausible"),
            ("hwmodel", "implausible", "2"),
            ("power", "op", "off"),
            OK,
        ],
        ..BASE
    },
    // Потеря devmgr с полученным Mmio до выдачи прав. Драйвер
    // на том же UART может запуститься только после возврата устройства.
    Case {
        name: "service-devmgr-restart",
        smp: 4,
        service: Some(&run::SERVICE),
        debug_only: true,
        append: "aid.tty=uart aid.devmgr.fail=claim",
        expect: &[("@devmgr", "fault", "after-claim"), ("@supervisor", "reconnect", "devmgr"),
            ("power", "op", "off"), OK],
        ..BASE
    },
    // Первая очередь уже передана vcon. После потери супервизора
    // повторный драйвер подтверждает сброс и обслуживает отдельную оболочку.
    Case {
        name: "service-supervisor-restart",
        smp: 4,
        service: Some(&run::SERVICE_TWO_TTY),
        debug_only: true,
        append: "aid.tty=vcon,uart aid.supervisor.fail=driver",
        expect: &[("@supervisor", "fault", "after-ready"), ("@init-restart", "service", "supervisor"),
            ("@init-queue", "previous", "returned"), ("power", "op", "off"), OK],
        ..BASE
    },
    // Запущенный vcon без подтверждения сброса не отдаёт очередь.
    // Супервизор обязан обработать управляющий канал и заменить только vcon.
    Case {
        name: "service-vcon-reset",
        smp: 4,
        debug_only: true,
        service: Some(&run::SERVICE_TWO_TTY),
        append: "aid.tty=vcon,uart aid.vcon.reset=stall",
        expect: &[
            ("@driver-stop", "reason", "reset-failed"), ("@init-queue", "previous", "returned"),
            ("power", "op", "off"), OK,
        ],
        ..BASE
    },
    // Минимум из раздела 2.1. Помимо EL0, в 128 МиБ входят
    // резервы ядра, пакет, DTB и буферы командной строки.
    Case {
        name: "service-128m",
        smp: 2,
        mem_mib: 128,
        service: Some(&run::SERVICE),
        append: "aid.tty=uart",
        expect: &[("mm", "ram_bytes", "134217728"), ("@supervisor", "claim", "0"), ("@devmgr", "claim", "1"),
            ("power", "op", "off"), OK],
        ..BASE
    },
    Case {
        name: "service-uart-queue",
        smp: 2,
        debug_only: true,
        append: "aid.tx_test=busy aid.level_late=1",
        service: Some(&run::SERVICE),
        expect: &[
            ("uart-tx", "mode", "timer"),
            ("uart-tx", "fallback", "0"),
            ("spi-level", "delayed", "1"),
            ("spi-level", "failed", "0"),
            ("power", "op", "off"),
            OK,
        ],
        ..BASE
    },
    Case {
        name: "service-uart",
        smp: 2,
        service: Some(&run::SERVICE),
        expect: &[MMU_ON, EARLY_MMU, CALIBRATED, RECORDER, ("power", "op", "off"), OK],
        ..BASE
    },
    // Медленный порт (ADR 061): вывод драйвера `uart` — темпом 115200 бод, как на плате; большой
    // вывод `mon` заполняет очередь канала консоли, оболочка ждёт места, а не теряет вывод.
    Case {
        name: "service-uart-paced",
        smp: 2,
        service: Some(&run::SERVICE_PACED),
        append: "aid.uart.pace=115200",
        expect: &[("proc-spawn", "name", "mon"), ("power", "op", "off"), OK],
        ..BASE
    },
    // Ctrl+C (Э3, ADR 062): `hog cpu --deaf` его не слушает — оболочка завершает дерево программы
    // через 2 с, по второму Ctrl+C — сразу (`@aid:proc-terminate by=<оболочка> code=137`); `mon
    // log -f` следит до Ctrl+C; `hog keys` получает стрелку. Вердикт — `run::SERVICE_INTR`.
    Case {
        name: "service-intr",
        smp: 2,
        service: Some(&run::SERVICE_INTR),
        expect: &[("proc-terminate", "code", "137"), ("power", "op", "off"), OK],
        ..BASE
    },
    // SAK (Э3, ADR 062; концепт TTY 3.6): BREAK линии через мультиплексор QEMU при программе, которая
    // Ctrl+C не слушает, — `tty` обрывает стек, супервизор завершает дерево сеанса (`proc-terminate
    // code=129`) и запускает новую оболочку. Вердикт — `run::SERVICE_SAK`.
    Case {
        name: "service-sak",
        smp: 2,
        service: Some(&run::SERVICE_SAK),
        expect: &[("proc-terminate", "code", "129"), ("power", "op", "off"), OK],
        ..BASE
    },
    // Прошивка включает FIFO PL011. Одно прерывание может охватывать
    // несколько порций ввода драйвера даже после сброса причины IRQ.
    Case {
        name: "service-files-uefi",
        cpu: "max",
        smp: 2,
        level: Some(IsaLevel::A2),
        uefi: true,
        service: Some(&run::SERVICE_FILES_UEFI),
        append: "aid.tty=uart aid.ramfs=uart",
        expect: &[("handoff", "kind", "uefi"), ("power", "op", "off"), OK],
        ..BASE
    },
    // Том доступен только на выбранном терминале, в пределах одного сеанса.
    Case {
        name: "service-files-stop",
        smp: 2,
        debug_only: true,
        service: Some(&run::SERVICE_FILES_STOP),
        append: "aid.tty=uart aid.ramfs=uart aid.ramfs.test=stop",
        expect: &[("proc-terminate", "code", "129"), ("power", "op", "off"), OK],
        ..BASE
    },
    Case {
        name: "service-files-sak",
        smp: 2,
        service: Some(&run::SERVICE_SAK),
        append: "aid.tty=uart aid.ramfs=uart",
        expect: &[("proc-spawn", "name", "fs"), ("power", "op", "off"), OK],
        ..BASE
    },
    // Два терминала (Э3, ADR 062; С8): UART и virtio-console, у каждого своя оболочка; ответы не
    // перепутаны. Вердикт — `run::SERVICE_TWO_TTY` (вывод второго терминала — `vcon.out`).
    Case {
        name: "service-files",
        smp: 2,
        mem_mib: 128,
        service: Some(&run::SERVICE_FILES),
        append: "aid.tty=uart,vcon aid.ramfs=uart",
        expect: &[("mm", "ram_bytes", "134217728"), ("proc-spawn", "name", "fs"), ("power", "op", "off"), OK],
        ..BASE
    },
    Case {
        name: "service-two-tty",
        smp: 2,
        service: Some(&run::SERVICE_TWO_TTY),
        expect: &[("power", "op", "off"), OK],
        ..BASE
    },
    // Э5. Ввод с клавиатуры и снимки GOP, в том числе возврат экрана от EL0 при панике.
    Case {
        name: "service-screen",
        smp: 2,
        uefi: true,
        keyboard: Some(Keyboard::Virtio),
        service: Some(&run::SERVICE_SCREEN),
        expect: &[FB_ON, ("proc-spawn", "name", "kbd"), ("proc-spawn", "name", "fbterm"), ("power", "op", "off"), OK],
        ..BASE
    },
    Case {
        name: "service-usb-keyboard",
        smp: 2,
        uefi: true,
        smmu: true,
        keyboard: Some(Keyboard::Usb),
        service: Some(&run::SERVICE_USB_SCREEN),
        expect: &[
            FB_ON, ("smmu", "two_level", "1"), ("proc-spawn", "name", "usbkbd"),
            ("proc-spawn", "name", "fbterm"), ("power", "op", "off"), OK,
        ],
        ..BASE
    },
    Case {
        name: "service-usb-pci-port",
        cpu: "max",
        smp: 2,
        uefi: true,
        acpi: true,
        smmu: true,
        pci_port: Some(PciPort::Usb),
        keyboard: Some(Keyboard::Usb),
        service: Some(&run::SERVICE_USB_SCREEN),
        expect: &[
            FB_ON, ("@pci-child", "rid", "256"), ("@pci-root", "functions", "3"),
            ("proc-spawn", "name", "usbkbd"), ("proc-spawn", "name", "fbterm"),
            ("power", "op", "off"), OK,
        ],
        ..BASE
    },
    Case {
        name: "service-usb-pci-roots",
        keyboard: Some(Keyboard::Usb),
        service: Some(&run::SERVICE_USB_ROOTS),
        expect: &[
            FB_ON, ("platform", "model", "ACPI: BOCHS BXPC"),
            ("devices", "count", "37"), ("smmu", "two_level", "1"),
            ("@pci-root", "bus", "192"), ("@pci-root", "bus", "96"),
            ("@pci-root", "bus", "48"), ("@pci-root", "bus", "0"),
            ("@pci-root", "functions", "20"),
            ("@pci-child", "rid", "49408"), ("@pci-child", "rid", "24832"), ("@pci-child", "rid", "12544"),
            ("proc-spawn", "name", "usbkbd"), ("proc-spawn", "name", "fbterm"),
            ("power", "op", "off"), OK,
        ],
        ..FOUR_ROOTS
    },
    Case {
        name: "service-files-three",
        smp: 2,
        uefi: true,
        keyboard: Some(Keyboard::Virtio),
        service: Some(&run::SERVICE_THREE_TTY),
        append: "aid.tty=uart,vcon,screen aid.ramfs=uart",
        expect: &[FB_ON, ("proc-spawn", "name", "fs"), ("proc-spawn", "name", "fbterm"), ("power", "op", "off"), OK],
        ..BASE
    },
    Case {
        name: "service-three-tty",
        smp: 2,
        uefi: true,
        keyboard: Some(Keyboard::Virtio),
        service: Some(&run::SERVICE_THREE_TTY),
        append: "aid.tty=uart,vcon,screen",
        expect: &[FB_ON, ("proc-spawn", "name", "kbd"), ("proc-spawn", "name", "fbterm"), ("power", "op", "off"), OK],
        ..BASE
    },
    Case {
        name: "service-screen-panic",
        smp: 2,
        uefi: true,
        keyboard: Some(Keyboard::Virtio),
        debug_only: true,
        selftest: "fbpanic",
        append: "aid.init=service",
        expect: &[FB_ON, ("proc-spawn", "name", "fbterm"), ("panic", "msg", "самопроверка: возврат экрана от fbterm"),
            ("diag", "event", "end"), ("done", "status", "panic")],
        ..BASE
    },
    // Правка строки и история (Э4, ADR 063): ↑, курсор внутри строки, End. Вердикт —
    // `run::SERVICE_EDIT`.
    Case {
        name: "service-edit",
        smp: 2,
        service: Some(&run::SERVICE_EDIT),
        expect: &[("power", "op", "off"), OK],
        ..BASE
    },
    // Каналы и capabilities по просьбе (Э4, ADR 063): `hog emit | hog count` в два и три звена,
    // `run … +diag`, отказ `+power`, `caps`, Ctrl+C на конвейере. Вердикт — `run::SERVICE_PIPE`.
    Case {
        name: "service-pipe",
        smp: 2,
        service: Some(&run::SERVICE_PIPE),
        expect: &[("power", "op", "off"), OK],
        ..BASE
    },
    // Живость `tty` (Э3, ADR 062): первый `tty` не отвечает на PING (`aid.tty.stall=1`) — init
    // завершает его (код 124) и запускает стек терминалов заново. Вердикт — `run::SERVICE_TTY_STALL`.
    Case {
        name: "service-tty-stall",
        smp: 2,
        service: Some(&run::SERVICE_TTY_STALL),
        append: "aid.tty.stall=1",
        expect: &[("proc-terminate", "code", "124"), ("power", "op", "off"), OK],
        ..BASE
    },
    // Перерисовка строки ввода (Э3, ADR 062): строка журнала init раз в секунду рвёт набранное;
    // сервер терминалов узнаёт о ней от драйвера (`KLINES` — проба перед вводом) и рисует
    // приглашение с набранным заново. Вердикт сценария — `run::SERVICE_REDRAW`.
    Case {
        name: "service-redraw",
        smp: 2,
        service: Some(&run::SERVICE_REDRAW),
        append: "aid.init.tick=1000",
        expect: &[("power", "op", "off"), OK],
        ..BASE
    },
    // Пакетный монитор (ADR 061, В10): init в режиме службы запускает `mon` до консоли; отчёт —
    // в журнал (на плате — HDMI, журнал в ОЗУ и QR), систему выключает сам `mon` (`--then off`,
    // копия `Power` — ему). Вердикт сценария — `run::SERVICE_MON`.
    Case {
        name: "service-mon",
        smp: 2,
        service: Some(&run::SERVICE_MON),
        append: "aid.mon=all aid.mon.then=off",
        expect: &[("proc-spawn", "name", "mon"), ("power", "op", "off"), OK],
        ..BASE
    },
    // Пакетный монитор в режиме проверок: после проверок init, до его выхода; код `mon` — проверка
    // init («aid.mon: пакетный монитор отработал»), после него всё убрано, как в любом прогоне.
    Case {
        name: "mon-batch",
        smp: 2,
        append: "aid.mon=all",
        expect: &[
            ("proc-spawn", "name", "mon"),
            INIT_OK,
            INIT_SPOKE,
            CAPS_CLEAN,
            THREADS_CLEAN,
            PROCS_CLEAN,
            PAGES_CLEAN,
            POOLS_LIVE,
            POOLS_MONEY,
            POOLS_OBJS,
            POOLS_FRAMES,
            OK,
        ],
        ..BASE
    },
    // Сторож пользовательской среды (ADR 060): супервизор ждёт 5 с до консоли (`aid.init.hold`) при
    // сроке сторожа 2 с — служба доходит до сценария, только если супервизор гладит сторожа в ожиданиях.
    Case {
        name: "service-pet",
        smp: 2,
        service: Some(&run::SERVICE),
        append: "aid.wdog=2 aid.init.hold=5000",
        expect: &[
            ("watchdog-arm", "after_s", "2"),
            ("user", "text", "supervisor: aid.init.hold=5000 мс — пауза со сторожем"),
            ("power", "op", "off"),
            OK,
        ],
        ..BASE
    },
    // init не гладит сторожа (`aid.init.stall=1`): через 3 с — `@aid:watchdog reason=user`,
    // аварийная сводка, хвост самописца, итог `watchdog`, перезагрузка.
    Case {
        name: "service-wdog",
        smp: 2,
        append: "aid.init=service aid.wdog=3 aid.init.stall=1",
        watchdog: true,
        expect: &[
            ("watchdog-arm", "after_s", "3"),
            ("watchdog", "reason", "user"),
            ("diag", "reason", "watchdog"),
            ("diag", "section", "proc"),
            ("diag", "event", "end"),
            ("done", "status", "watchdog"),
        ],
        order: &["watchdog", "diag", "trace", "done"],
        ..BASE
    },
    // Перезагрузка с журналом на ESP: ядро — тёплый сброс с меткой `STATE_REBOOT`, загрузчик
    // сохраняет журнал и загружает систему снова; вторая оболочка выключает её, `LOG.TXT` —
    // журнал второй загрузки.
    Case {
        name: "service-reboot-log",
        cpu: "max",
        level: Some(IsaLevel::A2),
        smp: 2,
        uefi: true,
        esp_log: true,
        append: "aid.log=esp",
        service: Some(&run::SERVICE_REBOOT),
        expect: &[
            ("handoff", "kind", "uefi"),
            FB_ON,
            FB_QUIET,
            ("power", "op", "reboot"),
            ("power", "op", "off"),
            OK,
        ],
        ..BASE
    },
    // Детектор взаимоблокировки (lock::wait_turn): очередь стоит — паника; движущаяся длинная
    // очередь (64 ЦП-ядра под TCG) — нет (кейс `a53-64-cores`).
    Case {
        name: "lock-deadlock",
        smp: 1,
        selftest: "deadlock",
        expect: &[
            ("panic", "msg", "спин-блокировка: очередь не продвигается 2 с (впереди 1) — взаимоблокировка?"),
            ("done", "status", "panic"),
        ],
        crash_symbol: Some("selftest::deadlock"),
        ..BASE
    },
    Case {
        name: "lock-rank",
        smp: 1,
        selftest: "lockrank",
        expect: &[("done", "status", "panic")],
        crash_symbol: Some("lock::enter"),
        debug_only: true,
        ..BASE
    },
    Case {
        name: "undef-exception",
        cpu: "cortex-a72",
        smp: 1,
        el2: false,
        selftest: "undef",
        expect: &[("exception", "ec", "0x0"), ("done", "status", "panic")],
        crash_symbol: Some("selftest::run"),
        ..BASE
    },
    Case {
        name: "wx-rodata-write",
        cpu: "cortex-a76",
        smp: 1,
        level: Some(IsaLevel::A1),
        selftest: "rodata",
        expect: &[("exception", "ec", "0x25"), ("done", "status", "panic")],
        crash_symbol: Some("selftest::run"),
        ..BASE
    },
    Case {
        name: "wx-data-exec",
        smp: 1,
        selftest: "nx",
        expect: &[("exception", "ec", "0x21"), ("done", "status", "panic")],
        crash_symbol: Some("kmain_va"),
        ..BASE
    },
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cases_are_consistent() {
        for (i, a) in CASES.iter().enumerate() {
            assert!(!a.name.is_empty());
            assert!(
                CASES[i + 1..].iter().all(|b| b.name != a.name),
                "{}",
                a.name
            );
            assert!(
                a.clusters == 0 || a.smp.is_multiple_of(a.clusters),
                "{}",
                a.name
            );
            assert!(
                a.gic != 2 || a.smp <= 8,
                "GICv2 — не больше 8 ЦП-ядер: {}",
                a.name
            );
            if a.keyboard == Some(Keyboard::Usb) {
                assert!(a.uefi && a.gic == 3, "USB без UEFI или ITS: {}", a.name);
                assert_eq!(!a.smmu, a.append.contains("aid.kbd_test=no-smmu"), "{}", a.name);
            }
            if a.four_pci_roots {
                assert!(a.uefi && a.acpi && a.smmu, "{}", a.name);
            }
            if let Some(port) = a.pci_port {
                assert!(a.smmu && !a.four_pci_roots && !a.edu_pair, "{}", a.name);
                assert_eq!(matches!(port, PciPort::Usb | PciPort::UsbMsix), a.keyboard == Some(Keyboard::Usb));
            }
            assert!(!a.expect.is_empty(), "{}: нет ожиданий", a.name);
        }
    }
}
