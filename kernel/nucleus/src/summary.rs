// SPDX-License-Identifier: Apache-2.0
//! Сводка загрузки — что ядро узнало о железе (раздел 4). Печатает строки для
//! человека и машинные строки `@aid:…`, которые разбирает aidctl.

#![forbid(unsafe_code)]
use core::fmt::{self, Write};
use core::sync::atomic::{AtomicU64, Ordering};

use aid_hwgraph::{Feature, FeatureSet, IdRegs, IsaLevel, Midr, cache};

use crate::arch::psci;
use crate::console::{Hz, Quoted, Size};
use crate::smp::{self, ProbeState};
use crate::{EarlyBoot, IMAGE_LEVEL, VERSION, arch, kprint, kprintln};

/// Привязка ЦП-ядер и участков памяти к узлам NUMA. Размеры из DT описывают
/// топологию. Сколько памяти ядро вправе использовать, определяет BootInfo.
pub fn print_numa(fdt: &aid_fdt::Fdt<'_>) {
    let cpus = smp::table().cpus();
    let (mut count, mut domains, mut ranges) = (0, 0, 0);
    for (n, c) in cpus.iter().enumerate() {
        if let Some(id) = c.numa {
            if !cpus[..n].iter().any(|other| other.numa == Some(id)) {
                domains += 1;
            }
            count += 1;
            kprintln!("@aid:numa_cpu cpu={n} domain={id}");
        }
    }
    for node in fdt.root().children() {
        if node.device_type() == Some("memory") && node.is_enabled()
            && let Some(id) = node.property("numa-node-id").and_then(|p| p.as_u32())
        {
            for (base, size) in node.reg().filter(|(base, size)| *size > 0 && base.checked_add(*size).is_some()).take(64) {
                if ranges == 64 {
                    break;
                }
                kprintln!("@aid:numa_ram domain={id} base={base:#x} bytes={size}");
                ranges += 1;
            }
        }
    }
    if count != 0 || ranges != 0 {
        kprintln!("@aid:numa cpus={count} cpu_domains={domains} ram_ranges={ranges}");
    }
}

/// Имена функций через пробел.
pub struct FeatureList(pub FeatureSet);

impl fmt::Display for FeatureList {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, feature) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_char(' ')?;
            }
            f.write_str(feature.name())?;
        }
        Ok(())
    }
}

/// Функции уровня ISA, которых нет в наборе.
pub struct Missing(pub FeatureSet, pub IsaLevel);

impl fmt::Display for Missing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, feature) in self.0.missing(self.1.required()).enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            f.write_str(feature.name())?;
        }
        Ok(())
    }
}

pub fn print(s: &EarlyBoot) {
    let el = arch::current_el();
    kprintln!(
        "@aid:boot ver={VERSION} image={} entry_el={} mode={} el={el} base={:#x} link={:#x} dtb={:#x}",
        IMAGE_LEVEL.name(),
        s.entry_el,
        s.mode.letter(),
        s.base,
        arch::link_base(),
        s.dtb
    );
    kprintln!(
        "  ядро работает в EL{el}; образ по адресу {:#x}, DTB {:#x}",
        s.base,
        s.dtb
    );
    print_platform(s);
    print_cpus(s);
    print_system(s);
}

fn print_platform(s: &EarlyBoot) {
    let p = &s.platform;
    kprintln!("Платформа: {}", p.model);
    for (base, size) in p.memory() {
        kprintln!("  память: {base:#x}, {}", Size(*size));
    }
    match p.gic {
        Some(g) if g.version >= 3 => {
            kprint!(
                "  GIC v{}: GICD {:#x}, GICR {:#x}",
                g.version,
                g.dist,
                g.cpu_or_redist
            );
            match g.its.first() {
                Some(its) => kprintln!(", ITS {its:#x}"),
                None => kprintln!(", без ITS"),
            }
        }
        Some(g) => kprintln!(
            "  GIC v{}: GICD {:#x}, GICC {:#x}",
            g.version,
            g.dist,
            g.cpu_or_redist
        ),
        None => kprintln!("  GIC: не найден в DT"),
    }
    let freq = arch::counter_freq();
    let timer = if p.timer {
        "Generic Timer"
    } else {
        "узла таймера нет в DT"
    };
    kprintln!("  таймер: {timer}, счётчик {}", Hz(freq));
    match p.uart {
        Some(uart) => kprintln!("  консоль: PL011 {uart:#x}"),
        None => kprintln!("  консоль: нет"),
    }
    let (major, minor) = psci::version().unwrap_or((0, 0));
    match p.psci {
        Some(c) => kprintln!("  PSCI {major}.{minor} через {}", c.name()),
        None => kprintln!("  PSCI: нет узла /psci — вторичные ЦП-ядра недоступны"),
    }
    kprintln!(
        "@aid:platform model={} mem_bytes={} gic={} its={:#x} timer_hz={freq} uart={:#x} psci={} psci_ver={major}.{minor}",
        Quoted(p.model),
        p.memory_total(),
        p.gic.map_or(0, |g| g.version),
        p.gic.and_then(|g| g.its.first()).unwrap_or(0),
        p.uart.unwrap_or(0),
        p.psci.map_or("none", |c| c.name())
    );
    if p.psci.is_some() {
        print_psci_features();
    }
}

/// Что прошивка объявляет для конца работы (на первом экране — даже если запуск зависнет):
/// `SYSTEM_RESET2` и `MEM_PROTECT`. С журналом в ОЗУ (`aid.log=esp`) защита памяти
/// выключается: при включённой прошивка затирает ОЗУ при сбросе, и журнал бы не уцелел
/// (ADR 048; только в режиме журнала — это отладочная загрузка).
fn print_psci_features() {
    let word = |yes: bool| if yes { "advertised" } else { "absent" };
    let (reset2, mem_protect) = psci::probe_features();
    kprintln!(
        "@aid:psci reset2={} mem_protect={}",
        word(reset2),
        word(mem_protect)
    );
    if crate::console::memlog_active() && mem_protect {
        match psci::mem_protect_off() {
            Some(was) => {
                kprintln!("@aid:psci mem_protect_off was={}", if was { "on" } else { "off" });
                if was {
                    kprintln!("Защита памяти PSCI была включена — выключена ради журнала в ОЗУ.");
                }
            }
            None => kprintln!("@aid:psci mem_protect_off failed"),
        }
    }
}

/// Кластеров, в которых ЦП-ядра разных классов (опрошенные): топология противоречит регистрам.
fn mixed_clusters(t: &smp::CpuTable) -> usize {
    let probed = t.cpus().iter().filter(|c| c.state.ok());
    aid_hwgraph::calib::mixed_groups(probed.map(|c| (c.cluster, c.class)))
}

fn print_cpus(s: &EarlyBoot) {
    let t = smp::table();
    let probed = t.cpus().iter().filter(|c| c.state.ok()).count();
    let topo = match t.scheme {
        None => "по cpu-map",
        Some(aid_hwgraph::topology::MpidrScheme::DynamIq) => "по MPIDR, DynamIQ: Aff1 — ядро",
        Some(aid_hwgraph::topology::MpidrScheme::Smt) => "по MPIDR, SMT: Aff0 — поток",
        Some(aid_hwgraph::topology::MpidrScheme::Classic) => "по MPIDR, Aff0 — ядро",
    };
    kprintln!(
        "ЦП-ядра: {} в DT, опрошено {probed}; кластеров {} ({topo}), классов {}",
        t.count,
        t.clusters,
        s.classes
    );
    let mixed = mixed_clusters(t);
    if mixed != 0 {
        kprintln!(
            "Внимание: кластеров с ЦП-ядрами разных классов — {mixed}: топология противоречит регистрам"
        );
    }
    if t.truncated {
        kprintln!(
            "  предупреждение: в DT больше {} ЦП-ядер, лишние пропущены",
            smp::MAX_CORES
        );
    }
    for (n, c) in t.cpus().iter().enumerate() {
        let mpidr = c.mpidr.affinity();
        if !c.state.ok() {
            match c.state {
                ProbeState::OnFailed(code) => kprintln!(
                    "  #{n} MPIDR {mpidr:#x}: CPU_ON вернул {} ({code})",
                    psci::error_name(code)
                ),
                other => kprintln!("  #{n} MPIDR {mpidr:#x}: не опрошено ({})", other.name()),
            }
            kprintln!(
                "@aid:cpu n={n} mpidr={mpidr:#x} state={} cluster={}",
                c.state.name(),
                c.cluster
            );
            continue;
        }
        let midr = Midr(c.regs.midr);
        let level = IsaLevel::best(FeatureSet::detect(&c.regs));
        let boot = if c.state == ProbeState::Boot {
            ", загрузочное"
        } else {
            ""
        };
        kprintln!(
            "  #{n} MPIDR {mpidr:#x}: {midr}, кластер {}, класс {}, уровень {}{boot}",
            c.cluster,
            c.class,
            level.name()
        );
        kprint!("     ");
        for (i, info) in cache::caches(&c.regs).enumerate() {
            let sep = if i > 0 { " · " } else { "" };
            kprint!(
                "{sep}L{}{} {} {}-way",
                info.level,
                info.kind.suffix(),
                Size(info.size()),
                info.ways
            );
        }
        kprintln!(
            " · строка {} Б · PA {} бит",
            c.regs.dcache_line(),
            c.regs.pa_bits()
        );
        kprintln!(
            "@aid:cpu n={n} mpidr={mpidr:#x} midr={:#x} model={} state={} cluster={} class={} level={}",
            c.regs.midr,
            Quoted(midr),
            c.state.name(),
            c.cluster,
            c.class,
            level.name()
        );
    }
    kprintln!("Классы ЦП-ядер по декларации (модель MIDR и L2; по замерам — после калибровки):");
    for class in 0..s.classes {
        let mut members = t
            .cpus()
            .iter()
            .filter(|c| c.state.ok() && c.class as usize == class);
        if let Some(first) = members.next() {
            kprintln!(
                "  класс {class}: {} ×{}",
                Midr(first.regs.midr),
                1 + members.count()
            );
            print_idregs(class, &first.regs);
        }
    }
}

fn print_system(s: &EarlyBoot) {
    kprintln!("Функции, общие для всех ЦП-ядер ({}):", s.system.len());
    let mut col = 0usize;
    kprint!(" ");
    for feature in s.system.iter() {
        let name = feature.name();
        if col + name.len() > 72 {
            kprintln!();
            kprint!(" ");
            col = 0;
        }
        kprint!(" {name}");
        col += name.len() + 1;
    }
    kprintln!();
    let granule = if s.system.contains(Feature::Gran16K) {
        "16K"
    } else if s.system.contains(Feature::Gran4K) {
        "4K"
    } else {
        "64K"
    };
    kprintln!(
        "Уровень ISA системы: {} ({}); образ {} совместим",
        s.best.name(),
        s.best.title(),
        IMAGE_LEVEL.name()
    );
    let note = if granule == "16K" {
        ""
    } else {
        " — 16K поддерживают не все ЦП-ядра"
    };
    kprintln!("Гранула по возможностям ЦП-ядер: {granule}{note}");
    let t = smp::table();
    kprintln!(
        "@aid:hw cores={} probed={} clusters={} topo={} mixed_clusters={} classes={} sys_level={} vhe={} granule={granule} features={}",
        t.count,
        t.cpus().iter().filter(|c| c.state.ok()).count(),
        t.clusters,
        t.scheme.map_or("cpu-map", |s| s.name()),
        mixed_clusters(t),
        s.classes,
        s.best.name(),
        u8::from(s.system.contains(Feature::Vhe)),
        s.system.len()
    );
    kprintln!("@aid:features list={}", Quoted(FeatureList(s.system)));
}

/// Сырые ID-регистры класса — для диагностики и будущего `aidctl hw dump`.
fn print_idregs(class: usize, r: &IdRegs) {
    kprintln!(
        "@aid:idregs class={class} midr={:#x} revidr={:#x} pfr0={:#x} pfr1={:#x} dfr0={:#x} isar0={:#x} isar1={:#x} isar2={:#x}",
        r.midr,
        r.revidr,
        r.pfr0,
        r.pfr1,
        r.dfr0,
        r.isar0,
        r.isar1,
        r.isar2
    );
    kprintln!(
        "@aid:idregs class={class} mmfr0={:#x} mmfr1={:#x} mmfr2={:#x} mmfr3={:#x} zfr0={:#x} smfr0={:#x} ctr={:#x} clidr={:#x} dczid={:#x} ccsidr={:#x},{:#x},{:#x},{:#x}",
        r.mmfr0,
        r.mmfr1,
        r.mmfr2,
        r.mmfr3,
        r.zfr0,
        r.smfr0,
        r.ctr,
        r.clidr,
        r.dczid,
        r.ccsidr[0],
        r.ccsidr[1],
        r.ccsidr[2],
        r.ccsidr[3]
    );
}

/// Память после включения MMU: гранула, KASLR, раскладка, W^X.
pub fn print_mm() {
    let mm = crate::mm::state();
    let (free, tables, next) = mm.setup_stats();
    let (idmap, kernel) = mm.roots();
    let el = arch::current_el();
    let kaslr = if mm.kaslr == crate::mm::KaslrSource::Off {
        "off"
    } else {
        "on"
    };
    kprintln!(
        "Память: MMU включён (EL{el}), гранула {}, VA {} бит; ядро по {:#x}, KASLR {} ({}), сдвиг {:#x}",
        mm.granule.name(),
        mm.va_bits,
        mm.kva_base,
        kaslr,
        mm.kaslr.name(),
        mm.kaslr_offset
    );
    kprintln!(
        "  ОЗУ {}, свободно {}, таблиц страниц {} ({}); линейное отображение {:#x}, MMIO {:#x}",
        Size(mm.ram.total()),
        Size(free),
        tables,
        Size(tables as u64 * mm.granule.size()),
        aid_mm::layout::LINEAR_BASE,
        aid_mm::layout::MMIO_BASE
    );
    kprintln!("  W^X: код RX, .rodata R, данные и стек RW+XN; TTBR0 отключён");
    kprintln!(
        "@aid:mm mmu=on early={early} el={el} granule={} va_bits={} kaslr={kaslr} kaslr_src={} kva={:#x} offset={:#x} linear={:#x} ram_bytes={} free_bytes={} tables={} ttbr1={:#x} idmap={:#x} mmio_bytes={}",
        mm.granule.name(),
        mm.va_bits,
        mm.kaslr.name(),
        mm.kva_base,
        mm.kaslr_offset,
        aid_mm::layout::LINEAR_BASE,
        mm.ram.total(),
        free,
        tables,
        kernel,
        idmap,
        next - aid_mm::layout::MMIO_BASE,
        early = u8::from(mm.early)
    );
}

/// Аллокатор кадров: объём, метаданные, крупнейший блок.
pub fn print_frames() {
    let f = crate::frames::get();
    let frame = 1u64 << f.shift;
    let largest = (0..f.max_order)
        .rev()
        .find(|&o| crate::frames::free_blocks(o) > 0)
        .unwrap_or(0);
    kprintln!(
        "Кадры: buddy, {} по {} ({}), свободно {}, метаданные {}; крупнейший свободный блок {}",
        f.managed,
        Size(frame),
        Size(f.managed * frame),
        Size(crate::frames::free_frames() * frame),
        Size(f.meta_bytes),
        Size(frame << largest)
    );
    kprintln!(
        "@aid:frames managed={} free={} frame_bytes={frame} meta_bytes={} max_order={} largest_order={largest}",
        f.managed,
        crate::frames::free_frames(),
        f.meta_bytes,
        f.max_order
    );
}

/// Контроллер прерываний и таймер ядра.
pub fn print_irq() {
    if let Some(ctrl) = crate::irq::distributor_control() {
        kprintln!(
            "@aid:gic-dist ctlr={ctrl:#x} ds={} bsp={}",
            (ctrl >> 6) & 1,
            smp::boot_index()
        );
    }
    kprintln!(
        "Прерывания: GICv{}, линий {}, таймер ядра — INTID {} ({})",
        crate::irq::version(),
        crate::irq::lines(),
        crate::timer::intid(),
        if arch::current_el() == 2 {
            "CNTHP, EL2"
        } else {
            "CNTP, EL1"
        }
    );
    kprintln!(
        "@aid:irq gic={} lines={} timer_intid={}",
        crate::irq::version(),
        crate::irq::lines(),
        crate::timer::intid()
    );
}

/// Время и таймеры к концу загрузки.
pub fn print_time() {
    let uptime = crate::timer::now_ns();
    let kernel_ns = uptime.saturating_sub(crate::timer::clock().ns(entry()));
    kprintln!(
        "Время: {} мс с включения счётчика; прерываний таймера {}, обработчиков {}, ждёт {}",
        uptime / 1_000_000,
        crate::timer::irqs(),
        crate::timer::callbacks(),
        crate::timer::pending()
    );
    kprintln!(
        "@aid:time freq_hz={} uptime_ns={uptime} timer_irqs={} callbacks={} pending={} kernel_ns={kernel_ns}",
        crate::timer::clock().freq(),
        crate::timer::irqs(),
        crate::timer::callbacks(),
        crate::timer::pending()
    );
    crate::timer::print_capacity();
    crate::sched::metrics::report();
    crate::trace::print_stats();
}

/// Вторичные ЦП-ядра в ядре.
pub fn print_smp(r: &smp::SmpResult) {
    let cores = smp::table().count;
    kprintln!(
        "SMP: в ядре {} из {cores} ЦП-ядер{}",
        r.online,
        if r.failed > 0 {
            " — часть не запустилась"
        } else {
            ""
        }
    );
    kprintln!(
        "@aid:smp online={} cores={cores} failed={} held={}",
        r.online,
        r.failed,
        r.held
    );
}

/// Митигации Spectre v2 / BHB на входе из EL0 (AUD3-01): вариант загрузочного ЦП-ядра, сколько
/// ЦП-ядер выбрали вариант и отличается ли он у кого-то (`mixed`).
pub fn print_mitigations() {
    let names = |s: u8| match s {
        0 => "none",
        1 => "on",
        2 => "unmitigated",
        _ => "unconfirmed",
    };
    let boot = crate::arch::mitigation(smp::boot_index());
    let (mut cores, mut mixed) = (0, false);
    for i in 0..smp::MAX_CORES {
        if let Some(m) = crate::arch::mitigation(i) {
            cores += 1;
            mixed |= Some(m) != boot;
        }
    }
    let Some((entry, arg, v2, bhb)) = boot else {
        return;
    };
    let (kind, k) = match (entry, arg) {
        (0, _) => ("plain", 0),
        (1, k) => ("loop", k),
        (2, _) => ("clrbhb", 0),
        (3, 0x8000_8000) => ("fw1", 0),
        (3, _) => ("fw3", 0),
        _ => ("?", 0),
    };
    let k = Kfmt(k);
    kprintln!("Митигации Spectre v2/BHB на входе из EL0: {kind}{k}; v2 — {}, BHB — {}", names(v2), names(bhb));
    kprintln!(
        "@aid:mitigations entry={kind}{k} v2={} bhb={} cores={cores} mixed={}",
        names(v2),
        names(bhb),
        u8::from(mixed)
    );
}

/// K цикла BHB после имени варианта (`loop24`); 0 — ничего.
struct Kfmt(u64);

impl core::fmt::Display for Kfmt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.0 != 0 { write!(f, "{}", self.0) } else { Ok(()) }
    }
}

/// Метка этапа загрузки: миллисекунды по системному счётчику (с запуска машины).
/// Счётчик при входе в ядро (0 — не отмечен): этапы печатают и время от него (ADR 050).
static ENTRY: AtomicU64 = AtomicU64::new(0);

/// Этапы загрузки для снимка (`aid_diag::section::sys::STAGES`): счётчик в момент этапа, 0 — не
/// пройден. Без RMW — годится до MMU.
static STAGES: [AtomicU64; aid_diag::section::sys::STAGES.len()] =
    [const { AtomicU64::new(0) }; aid_diag::section::sys::STAGES.len()];

/// Счётчик при входе в ядро.
pub fn entry() -> u64 {
    ENTRY.load(Ordering::Relaxed)
}

/// Счётчик этапа `i` (`sys::STAGES`), 0 — не пройден.
pub fn stage_ticks(i: usize) -> u64 {
    STAGES.get(i).map_or(0, |s| s.load(Ordering::Relaxed))
}

/// Отметить этап без строки журнала (запуск init: его строка — `@aid:init start`).
pub fn note_stage(name: &str, at: u64) {
    if let Some(i) = aid_diag::section::sys::STAGES.iter().position(|&n| n == name) {
        STAGES[i].store(at, Ordering::Relaxed);
    }
}

/// Отметить вход в ядро. Без RMW — годится до MMU.
pub fn mark_entry(counter: u64) {
    ENTRY.store(counter, Ordering::Relaxed);
}

/// Этап загрузки: `ms` — от включения счётчика (с прошивкой), `kernel_ms` — от входа в ядро.
pub fn stage(name: &str) {
    stage_at(name, arch::counter());
}

pub fn stage_at(name: &str, at: u64) {
    note_stage(name, at);
    let clock = aid_time::Clock::new(arch::counter_freq().max(1));
    let since_entry = at.saturating_sub(ENTRY.load(Ordering::Relaxed));
    kprintln!(
        "@aid:stage name={name} ms={} kernel_ms={} kernel_ns={}",
        clock.ns(at) / 1_000_000,
        clock.ns(since_entry) / 1_000_000,
        clock.ns(since_entry)
    );
}
