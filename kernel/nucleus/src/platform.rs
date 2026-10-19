//! Описание платформы из DT (этап S6): память, GIC, таймер, консоль, PSCI.

#![forbid(unsafe_code)]
use aid_fdt::Fdt;

use crate::arch::psci::Conduit;

pub const MAX_MEM: usize = 32;

/// Контроллер прерываний.
#[derive(Clone, Copy)]
pub struct Gic {
    pub version: u8,
    pub dist: u64,
    pub dist_size: u64,
    /// GICR для v3, GICC для v2.
    pub cpu_or_redist: u64,
    pub cpu_or_redist_size: u64,
    /// Шаг редистрибьюторов (`redistributor-stride`); 0 — по GICR_TYPER.
    pub redist_stride: u64,
    pub its: Option<u64>,
}

/// Прерывания Generic Timer (INTID): защищённый и обычный физические EL1,
/// виртуальный EL1, физический EL2, виртуальный EL2. 0 — нет в DT.
#[derive(Clone, Copy, Default)]
pub struct TimerIrqs {
    pub sec_phys: u32,
    pub phys: u32,
    pub virt: u32,
    pub hyp_phys: u32,
    pub hyp_virt: u32,
}

/// Устройств из DT, которые ядро раздаёт драйверам EL0.
pub const MAX_DEVICES: usize = 32;

/// Устройство для драйвера EL0 (раздел 12.7): регистры и прерывание.
#[derive(Clone, Copy, Debug, Default)]
pub struct Device {
    /// Вид (`aid_abi::device::*`).
    pub kind: u64,
    pub base: u64,
    pub size: u64,
    /// INTID (SPI) и тип срабатывания.
    pub intid: u32,
    pub edge: bool,
}

/// Сводка платформы.
pub struct Platform {
    pub model: &'static str,
    pub mem: [(u64, u64); MAX_MEM],
    pub mem_count: usize,
    pub gic: Option<Gic>,
    pub timer: bool,
    pub timer_irqs: TimerIrqs,
    pub uart: Option<u64>,
    pub psci: Option<Conduit>,
    pub bootargs: &'static str,
    /// Загрузочный пакет, принесённый загрузчиком: `[start, end)` физически
    /// (`/chosen/linux,initrd-start/end`).
    pub initrd: Option<(u64, u64)>,
    pub devices: [Device; MAX_DEVICES],
    pub device_count: usize,
}

impl Platform {
    pub fn memory(&self) -> &[(u64, u64)] {
        &self.mem[..self.mem_count]
    }

    pub fn memory_total(&self) -> u64 {
        self.memory().iter().map(|(_, size)| size).sum()
    }

    /// Путь UEFI (раздел 5.3): память — из карты UEFI, а не из DT; загрузочный пакет и
    /// параметры — из BootInfo. Смежные свободные участки сливаются; сколько не уместилось —
    /// в ответе.
    pub fn apply_boot_info(&mut self, info: &aid_bootinfo::BootInfo<'static>) -> usize {
        let mut mem = [(0, 0); MAX_MEM];
        let mut n = 0;
        let mut dropped = 0;
        let usable = info
            .regions()
            .filter(|r| r.kind == aid_bootinfo::MemKind::Usable && r.size != 0);
        for r in usable {
            if n > 0 {
                let (base, size): &mut (u64, u64) = &mut mem[n - 1];
                if base.checked_add(*size) == Some(r.base) {
                    *size = size.saturating_add(r.size);
                    continue;
                }
            }
            if n == MAX_MEM {
                dropped += 1;
                continue;
            }
            mem[n] = (r.base, r.size);
            n += 1;
        }
        self.mem = mem;
        self.mem_count = n;
        if let Some(bundle) = info.bundle() {
            self.initrd = Some(bundle);
        }
        if !info.cmdline().is_empty() {
            self.bootargs = info.cmdline();
        }
        dropped
    }
}

pub fn discover(fdt: &Fdt<'static>) -> Platform {
    let root = fdt.root();
    let model = root
        .property("model")
        .or_else(|| root.property("compatible"))
        .and_then(|p| p.as_str())
        .unwrap_or("неизвестная");

    let mut mem = [(0, 0); MAX_MEM];
    let mut mem_count = 0;
    for node in root.children() {
        if node.device_type() != Some("memory") || !node.is_enabled() {
            continue;
        }
        for (base, size) in node.reg() {
            if size != 0 && mem_count < MAX_MEM {
                mem[mem_count] = (base, size);
                mem_count += 1;
            }
        }
    }

    let chosen = fdt.find_node("/chosen");
    let uart = chosen
        .and_then(|c| c.property("stdout-path"))
        .and_then(|p| p.as_str())
        .and_then(|path| fdt.resolve(path))
        .filter(|n| n.is_compatible("arm,pl011"))
        .or_else(|| {
            fdt.nodes()
                .map(|e| e.node)
                .find(|n| n.is_compatible("arm,pl011") && n.is_enabled())
        })
        .and_then(|n| n.reg().next())
        .map(|(base, _)| base);

    let psci = ["arm,psci-1.0", "arm,psci-0.2", "arm,psci"]
        .iter()
        .find_map(|c| fdt.find_compatible(c))
        .and_then(|n| n.property("method"))
        .and_then(|p| p.as_str())
        .and_then(|m| match m {
            "smc" => Some(Conduit::Smc),
            "hvc" => Some(Conduit::Hvc),
            _ => None,
        });

    let (devices, device_count) = find_devices(fdt);
    Platform {
        model,
        mem,
        mem_count,
        gic: find_gic(fdt),
        timer: fdt.find_compatible("arm,armv8-timer").is_some(),
        timer_irqs: timer_irqs(fdt),
        uart,
        psci,
        bootargs: chosen
            .and_then(|c| c.property("bootargs"))
            .and_then(|p| p.as_str())
            .unwrap_or(""),
        initrd: chosen.and_then(|c| {
            let start = c.property("linux,initrd-start")?.as_u64()?;
            let end = c.property("linux,initrd-end")?.as_u64()?;
            (end > start).then_some((start, end))
        }),
        devices,
        device_count,
    }
}

/// Устройства virtio-mmio из DT: регистры и SPI (с типом: фронт или уровень).
fn find_devices(fdt: &Fdt<'static>) -> ([Device; MAX_DEVICES], usize) {
    let mut out = [Device::default(); MAX_DEVICES];
    let mut n = 0;
    for node in fdt.nodes().map(|e| e.node) {
        if n == MAX_DEVICES {
            break;
        }
        if !node.is_compatible("virtio,mmio") || !node.is_enabled() {
            continue;
        }
        let Some((base, size)) = node.reg().next().filter(|&(_, size)| size != 0) else {
            continue;
        };
        let Some(prop) = node.property("interrupts") else {
            continue;
        };
        let mut cells = prop.cells();
        let (Some(0), Some(num), Some(flags)) = (cells.next(), cells.next(), cells.next()) else {
            continue;
        };
        // SPI: INTID 32..1020; DT недоверенный — номер вне диапазона отбрасывается.
        let Some(intid) = num.checked_add(32).filter(|&i| i < 1020) else {
            continue;
        };
        out[n] = Device {
            kind: aid_abi::device::VIRTIO_MMIO,
            base,
            size,
            intid,
            // DT: 1 — фронт вверх, 4 — высокий уровень.
            edge: flags & 0xf == 1,
        };
        n += 1;
    }
    // Порядок — по адресу: номера устройств стабильны от загрузки к загрузке.
    out[..n].sort_unstable_by_key(|d| d.base);
    (out, n)
}

fn find_gic(fdt: &Fdt<'static>) -> Option<Gic> {
    if let Some(node) = fdt.find_compatible("arm,gic-v3") {
        let mut reg = node.reg();
        let (dist, dist_size) = reg.next()?;
        let (redist, redist_size) = reg.next().unwrap_or((0, 0));
        let redist_stride = node
            .property("redistributor-stride")
            .and_then(|p| p.as_u64())
            .unwrap_or(0);
        let its = node
            .children()
            .find(|c| c.is_compatible("arm,gic-v3-its"))
            .and_then(|c| c.reg().next())
            .map(|r| r.0);
        return Some(Gic {
            version: 3,
            dist,
            dist_size,
            cpu_or_redist: redist,
            cpu_or_redist_size: redist_size,
            redist_stride,
            its,
        });
    }
    const V2: [&str; 4] = [
        "arm,gic-400",
        "arm,cortex-a15-gic",
        "arm,cortex-a9-gic",
        "arm,gic-v2",
    ];
    let node = V2.iter().find_map(|c| fdt.find_compatible(c))?;
    let mut reg = node.reg();
    let (dist, dist_size) = reg.next()?;
    let (cpu, cpu_size) = reg.next().unwrap_or((0, 0));
    Some(Gic {
        version: 2,
        dist,
        dist_size,
        cpu_or_redist: cpu,
        cpu_or_redist_size: cpu_size,
        redist_stride: 0,
        its: None,
    })
}

/// `interrupts` узла таймера: тройки (тип, номер, флаги); тип 1 — PPI, INTID = 16 + номер.
fn timer_irqs(fdt: &Fdt<'static>) -> TimerIrqs {
    let mut ids = [0u32; 5];
    if let Some(prop) = fdt
        .find_compatible("arm,armv8-timer")
        .and_then(|n| n.property("interrupts"))
    {
        let mut cells = prop.cells();
        for slot in &mut ids {
            let (Some(kind), Some(num), Some(_flags)) = (cells.next(), cells.next(), cells.next())
            else {
                break;
            };
            // PPI — INTID 16..32, SPI — 32..1020; иное (недоверенный DT) — «нет».
            *slot = match kind {
                1 if num < 16 => 16 + num,
                0 if num < 1020 - 32 => 32 + num,
                _ => 0,
            };
        }
    }
    TimerIrqs {
        sec_phys: ids[0],
        phys: ids[1],
        virt: ids[2],
        hyp_phys: ids[3],
        hyp_virt: ids[4],
    }
}
