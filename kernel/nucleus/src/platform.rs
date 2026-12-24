// SPDX-License-Identifier: Apache-2.0
//! Описание платформы из DT (этап S6): память, GIC, таймер, консоль, PSCI.

#![forbid(unsafe_code)]
use aid_fdt::Fdt;
use aid_hwgraph::msi::{Controllers, Mapping};

use crate::arch::psci::Conduit;

pub const MAX_MEM: usize = 64;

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
    pub its: Controllers,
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

/// Устройств из DT, которые ядро раздаёт драйверам EL0: транспорты virtio-mmio (у QEMU
/// `virt` их 32) и UART консоли — последний слот за ним. Функции PCIe добавляет `dev::init`
/// в свой список (`dev::MAX`).
pub const MAX_DEVICES: usize = 33;
/// Транспортов virtio-mmio не больше: слот UART консоли они не занимают.
const MAX_VIRTIO: usize = MAX_DEVICES - 1;

/// SMMUv3 из DT (`arm,smmu-v3`, раздел 12.5).
#[derive(Clone, Copy, Debug, Default)]
pub struct Smmu {
    pub base: u64,
    pub size: u64,
    pub phandle: u32,
    /// Другой клиент использует контроллер или формат маршрута
    /// неизвестен. Регистры остаются за прошивкой.
    pub foreign: bool,
    /// `dma-coherent`: таблицы и очереди SMMU читает когерентно с кэшами ЦП.
    pub coherent: bool,
    /// INTID линий `eventq` и `gerror` (SPI, фронт); 0 — нет в DT.
    pub eventq: u32,
    pub gerror: u32,
}

pub const MAX_SMMUS: usize = 4;

/// Окно моста PCIe: адреса на шине PCI → адреса ЦП; `size` = 0 — окна нет.
#[derive(Clone, Copy, Debug, Default)]
pub struct PciWindow {
    pub pci: u64,
    pub cpu: u64,
    pub size: u64,
    pub prefetch_only: bool,
}

impl PciWindow {
    pub fn flags(self) -> u64 {
        if self.prefetch_only { aid_abi::pci::PREFETCH_ONLY } else { 0 }
    }

    pub fn bus_window(self) -> aid_abi::pci::Window {
        aid_abi::pci::Window::new(self.pci, self.size, self.flags()).unwrap_or_default()
    }
}

pub const MAX_IOMMU_MAP: usize = 4;

/// Мост PCIe с ECAM (`pci-host-ecam-generic`, раздел 12.6).
#[derive(Clone, Copy, Debug, Default)]
pub struct PciHost {
    pub ecam: u64,
    pub bus_start: u8,
    pub bus_end: u8,
    /// Окна памяти: 32-битное (непредвыбираемое) и 64-битное.
    pub mem32: PciWindow,
    pub mem64: PciWindow,
    /// `iommu-map-mask`: биты RID, по которым ищется запись.
    pub iommu_mask: u32,
    pub iommu_map: [Mapping; MAX_IOMMU_MAP],
    pub iommu_count: usize,
    /// `msi-map` (та же раскладка: RID → DeviceID у ITS с `phandle`) и его маска.
    pub msi_mask: u32,
    pub msi_map: [Mapping; MAX_IOMMU_MAP],
    pub msi_count: usize,
    /// `dma-coherent`: DMA функций за мостом когерентен с кэшами ЦП.
    pub coherent: bool,
}

/// Запись карты RID (`iommu-map`, `msi-map`) для `rid`: (`phandle` контроллера, номер).
/// Поверх маски из DT — `aid.pci_rid_mask` отладочного ядра.
fn map_rid(map: &[Mapping], mask: u32, rid: u32) -> Option<(u32, u32)> {
    let rid = rid & mask & crate::bootargs::pci_rid_mask().unwrap_or(u32::MAX);
    map.iter().find_map(|m| m.target(rid))
}

impl PciHost {
    /// StreamID функции с RID `rid` и `phandle` её SMMU; `None` — функция мимо SMMU.
    pub fn stream(&self, rid: u32) -> Option<(u32, u32)> {
        map_rid(&self.iommu_map[..self.iommu_count], self.iommu_mask, rid)
    }

    /// Контроллер ITS и DeviceID функции из одной записи `msi-map`.
    pub fn device_id(&self, rid: u32) -> Option<(u32, u32)> {
        map_rid(&self.msi_map[..self.msi_count], self.msi_mask, rid)
    }
}

/// Карта RID из свойства (четвёрки ячеек: RID, `phandle`, номер — одна ячейка, длина).
fn read_rid_map(node: &aid_fdt::Node<'static>, name: &str, out: &mut [Mapping]) -> Option<usize> {
    let Some(map) = node.property(name) else {
        return Some(0);
    };
    if map.value.is_empty() || !map.value.len().is_multiple_of(16) {
        return None;
    }
    let mut c = map.cells();
    let n = map.value.len() / 16;
    if n > out.len() {
        return None;
    }
    for i in 0..n {
        let entry = Mapping {
            rid: c.next()?,
            phandle: c.next()?,
            id: c.next()?,
            len: c.next()?,
        };
        if !entry.valid_after(&out[..i]) {
            return None;
        };
        out[i] = entry;
    }
    Some(n)
}

pub const MAX_PCI_HOSTS: usize = 4;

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
    /// DMA когерентен с кэшами ЦП (`dma-coherent`; у функции PCIe — у моста).
    pub coherent: bool,
}

impl Device {
    pub const EMPTY: Device = Device {
        kind: 0,
        base: 0,
        size: 0,
        intid: 0,
        edge: false,
        coherent: false,
    };
}

/// Сводка платформы.
pub struct Platform {
    pub model: &'static str,
    pub mem: [(u64, u64); MAX_MEM],
    pub mem_count: usize,
    pub gic: Option<Gic>,
    pub timer: bool,
    /// PMU описан прошивкой (узел DT `arm,armv8-pmuv3` или `arm,…-pmu`; на пути ACPI — из
    /// прерывания PMU в GICC): без этого ядро PMU не трогает — доступ может перехватываться в
    /// EL3 (ADR 052; Orange Pi 6 Plus PMU не описывает).
    pub pmu: bool,
    pub timer_irqs: TimerIrqs,
    pub uart: Option<u64>,
    pub psci: Option<Conduit>,
    pub bootargs: &'static str,
    /// Загрузочный пакет, принесённый загрузчиком: `[start, end)` физически
    /// (`/chosen/linux,initrd-start/end`).
    pub initrd: Option<(u64, u64)>,
    /// Буфер журнала ядра от загрузчика (`aid.log=esp`): физический адрес и размер с
    /// заголовком `aid_bootinfo::memlog`.
    pub memlog: Option<(u64, u64)>,
    /// Кадровый буфер GOP (путь UEFI, ADR 046): журнал ядра — ещё и на экран.
    pub fb: Option<aid_bootinfo::Framebuffer>,
    pub devices: [Device; MAX_DEVICES],
    pub device_count: usize,
}

/// SMMU и мосты PCIe из DT. Разбираются только после включения MMU (`discover_io`): до него
/// они не нужны, а каждое лишнее поле `Platform` — ещё копии на загрузочном стеке.
pub struct Io {
    pub smmus: [Smmu; MAX_SMMUS],
    pub smmu_count: usize,
    pub pci: [PciHost; MAX_PCI_HOSTS],
    pub pci_count: usize,
}

impl Io {
    pub fn smmus(&self) -> &[Smmu] {
        &self.smmus[..self.smmu_count]
    }

    pub fn pci_hosts(&self) -> &[PciHost] {
        &self.pci[..self.pci_count]
    }
}

/// SMMU и мосты PCIe из DT (после включения MMU).
pub fn discover_io(fdt: &Fdt<'static>) -> Io {
    let (smmus, smmu_count) = find_smmus(fdt);
    let (pci, pci_count) = find_pci_hosts(fdt);
    Io {
        smmus,
        smmu_count,
        pci,
        pci_count,
    }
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
        let keep = [
            info.bundle().map(|(start, end)| (start, end - start)),
            info.log(),
            info.dtb().map(|dtb| (dtb, 1)),
        ];
        // Пустой (0, 0) ничего не защищает: `pack_ram` пропускает записи нулевой длины.
        let keep: [(u64, u64); 3] = keep.map(|k| k.unwrap_or((0, 0)));
        let usable = info
            .regions()
            .filter(|r| r.kind == aid_bootinfo::MemKind::Usable)
            .map(|r| (r.base, r.size));
        let (n, dropped) = aid_bootinfo::pack_ram(usable, &mut mem, &keep);
        self.mem = mem;
        self.mem_count = n;
        if let Some(bundle) = info.bundle() {
            self.initrd = Some(bundle);
        }
        self.memlog = info.log();
        self.fb = info.framebuffer();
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
    let uart_node = chosen
        .and_then(|c| c.property("stdout-path"))
        .and_then(|p| p.as_str())
        .and_then(|path| fdt.resolve(path))
        .filter(|n| n.is_compatible("arm,pl011"))
        .or_else(|| {
            fdt.nodes()
                .map(|e| e.node)
                .find(|n| n.is_compatible("arm,pl011") && n.is_enabled())
        });
    let uart = uart_node.and_then(|n| n.reg().next()).map(|(base, _)| base);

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

    let (mut devices, mut device_count) = find_devices(fdt);
    // UART консоли — ещё и устройство для драйвера EL0 (ввод по прерыванию): если у узла есть
    // SPI. Без прерывания (мост ACPI без GSIV в SPCR) — только журнал ядра.
    if let Some(d) = uart_node.and_then(uart_device)
        && device_count < MAX_DEVICES
    {
        devices[device_count] = d;
        device_count += 1;
    }
    Platform {
        model,
        mem,
        mem_count,
        gic: find_gic(fdt),
        timer: fdt.find_compatible("arm,armv8-timer").is_some(),
        pmu: fdt.nodes().map(|e| e.node).any(|n| {
            n.is_enabled()
                && n.compatible()
                    .any(|c| c == "arm,armv8-pmuv3" || (c.starts_with("arm,") && c.ends_with("-pmu")))
        }),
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
        memlog: None,
        fb: None,
        devices,
        device_count,
    }
}

/// SPI из тройки ячеек GIC (тип, номер, флаги): INTID; иное (недоверенный DT) — `None`.
fn spi(kind: u32, num: u32) -> Option<u32> {
    (kind == 0)
        .then(|| num.checked_add(32))
        .flatten()
        .filter(|&i| i < 1020)
}

/// SMMUv3 из DT: регистры, когерентность, линии событий и глобальных ошибок.
fn find_smmus(fdt: &Fdt<'static>) -> ([Smmu; MAX_SMMUS], usize) {
    let mut out = [Smmu::default(); MAX_SMMUS];
    let mut n = 0;
    for node in fdt.nodes().map(|e| e.node) {
        let firmware = node.is_compatible("aid,firmware-smmu-v3");
        if !firmware && !node.is_compatible("arm,smmu-v3") {
            continue;
        }
        if n == MAX_SMMUS {
            for u in &mut out {
                u.foreign = true;
            }
            break;
        }
        let Some((base, size)) = node.reg().next().filter(|&(_, size)| size != 0) else {
            continue;
        };
        let phandle = node.phandle().unwrap_or(0);
        // Если есть другие потребители или неизвестная раскладка,
        // изменение CR0 могло бы оборвать их действующую трансляцию.
        let foreign = firmware
            || !node.is_enabled()
            || node.property("#iommu-cells").and_then(|v| v.as_u32()) != Some(1)
            || fdt.nodes().map(|e| e.node).any(|d| {
                d.property("iommus")
                    .is_some_and(|p| p.cells().any(|v| v == phandle))
                    || (!d.is_compatible("pci-host-ecam-generic")
                        && d.property("iommu-map")
                            .is_some_and(|p| p.cells().any(|v| v == phandle)))
            });
        let mut s = Smmu {
            base,
            size,
            phandle,
            foreign,
            coherent: node.property("dma-coherent").is_some(),
            ..Smmu::default()
        };
        if let (Some(names), Some(irqs)) = (
            node.property("interrupt-names"),
            node.property("interrupts"),
        ) {
            let mut cells = irqs.cells();
            for name in names.strings() {
                let (Some(kind), Some(num), Some(_flags)) =
                    (cells.next(), cells.next(), cells.next())
                else {
                    break;
                };
                match name {
                    "eventq" => s.eventq = spi(kind, num).unwrap_or(0),
                    "gerror" => s.gerror = spi(kind, num).unwrap_or(0),
                    _ => {}
                }
            }
        }
        out[n] = s;
        n += 1;
    }
    (out, n)
}

/// Мосты PCIe с ECAM: окно конфигурации, номера шин, окна памяти из `ranges` и
/// `iommu-map`.
fn find_pci_hosts(fdt: &Fdt<'static>) -> ([PciHost; MAX_PCI_HOSTS], usize) {
    let mut out = [PciHost::default(); MAX_PCI_HOSTS];
    let mut n = 0;
    for node in fdt.nodes().map(|e| e.node) {
        if n == MAX_PCI_HOSTS {
            break;
        }
        if !node.is_compatible("pci-host-ecam-generic") || !node.is_enabled() {
            continue;
        }
        let Some((ecam, ecam_size)) = node.reg().next().filter(|&(_, size)| size >= 1 << 20) else {
            continue;
        };
        let mut h = PciHost {
            ecam,
            iommu_mask: u32::MAX,
            msi_mask: u32::MAX,
            coherent: node.property("dma-coherent").is_some(),
            ..PciHost::default()
        };
        // Шин не больше, чем покрывает окно ECAM (1 МиБ на шину); меньше одной — не мост.
        let buses = (ecam_size >> 20).min(256) as u32;
        if buses == 0 {
            continue;
        }
        let (start, end) = node
            .property("bus-range")
            .map(|p| {
                let mut c = p.cells();
                (c.next().unwrap_or(0), c.next().unwrap_or(255))
            })
            .unwrap_or((0, 255));
        if start > end || start > 255 {
            continue;
        }
        h.bus_start = start as u8;
        h.bus_end = end.min(start.saturating_add(buses - 1)).min(255) as u8;
        // `ranges`: (флаги, адрес PCI — 2 ячейки) (адрес ЦП) (размер); ячейки — недоверенные
        // (`aid_fdt::pci_ranges` берёт только 1..=2, MDI-07).
        let (child, parent) = (node.cells(), node.parent_cells());
        if let Some(ranges) = node.property("ranges")
            && child.address == 3
        {
            for r in aid_fdt::pci_ranges(ranges.value, parent.address, child.size) {
                let w = PciWindow {
                    pci: r.pci,
                    cpu: r.cpu,
                    size: r.size,
                    prefetch_only: r.flags & (1 << 30) != 0,
                };
                match (r.flags >> 24) & 3 {
                    2 if h.mem32.size == 0 && !w.prefetch_only => h.mem32 = w,
                    3 if h.mem64.size == 0 => h.mem64 = w,
                    _ => {}
                }
            }
        }
        if let Some(mask) = node.property("iommu-map-mask").and_then(|p| p.as_u32()) {
            h.iommu_mask = mask;
        }
        if let Some(mask) = node.property("msi-map-mask").and_then(|p| p.as_u32()) {
            h.msi_mask = mask;
        }
        // (RID, phandle SMMU или ITS, StreamID или DeviceID — #iommu-cells = 1, длина).
        let Some(iommu) = read_rid_map(&node, "iommu-map", &mut h.iommu_map) else {
            continue;
        };
        let Some(msi) = read_rid_map(&node, "msi-map", &mut h.msi_map) else {
            continue;
        };
        h.iommu_count = iommu;
        h.msi_count = msi;
        out[n] = h;
        n += 1;
    }
    (out, n)
}

/// UART PL011 консоли как устройство: регистры и SPI.
fn uart_device(node: aid_fdt::Node<'static>) -> Option<Device> {
    let ((base, size), (intid, edge)) = node_regs_spi(node)?;
    Some(Device {
        kind: aid_abi::device::UART_PL011,
        base,
        size,
        intid,
        edge,
        coherent: false,
    })
}

/// Первая область регистров и SPI узла DT: (база, размер), (INTID, фронт ли). DT
/// недоверенный: пустая область, не SPI и номер вне 32..1020 — `None`.
fn node_regs_spi(node: aid_fdt::Node<'static>) -> Option<((u64, u64), (u32, bool))> {
    let reg = node.reg().next().filter(|&(_, size)| size != 0)?;
    let mut cells = node.property("interrupts")?.cells();
    let (Some(0), Some(num), Some(flags)) = (cells.next(), cells.next(), cells.next()) else {
        return None;
    };
    let intid = num.checked_add(32).filter(|&i| i < 1020)?;
    // DT: 1 — фронт вверх, 4 — высокий уровень.
    Some((reg, (intid, flags & 0xf == 1)))
}

/// Устройства virtio-mmio из DT: регистры и SPI (с типом: фронт или уровень).
fn find_devices(fdt: &Fdt<'static>) -> ([Device; MAX_DEVICES], usize) {
    let mut out = [Device::default(); MAX_DEVICES];
    let mut n = 0;
    for node in fdt.nodes().map(|e| e.node) {
        if n == MAX_VIRTIO {
            break;
        }
        if !node.is_compatible("virtio,mmio") || !node.is_enabled() {
            continue;
        }
        let Some(((base, size), (intid, edge))) = node_regs_spi(node) else {
            continue;
        };
        out[n] = Device {
            kind: aid_abi::device::VIRTIO_MMIO,
            base,
            size,
            intid,
            edge,
            coherent: node.property("dma-coherent").is_some(),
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
        let mut its = Controllers::default();
        for c in node
            .children()
            .filter(|c| c.is_enabled() && c.is_compatible("arm,gic-v3-its"))
        {
            its.insert(c.reg().next(), c.phandle());
        }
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
        its: Controllers::default(),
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
