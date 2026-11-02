//! Описание платформы из DT (этап S6): память, GIC, таймер, консоль, PSCI.

#![forbid(unsafe_code)]
use aid_fdt::Fdt;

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

/// Устройств из DT, которые ядро раздаёт драйверам EL0 (у QEMU `virt` транспортов
/// virtio-mmio — 32). Функции PCIe добавляет `dev::init` в свой список (`dev::MAX`).
pub const MAX_DEVICES: usize = 32;

/// SMMUv3 из DT (`arm,smmu-v3`, раздел 12.5).
#[derive(Clone, Copy, Debug, Default)]
pub struct Smmu {
    pub base: u64,
    pub size: u64,
    pub phandle: u32,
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
}

/// Запись `iommu-map`: RID `rid_base..rid_base + len` → StreamID `sid_base..` у SMMU с
/// `phandle` = `smmu`.
#[derive(Clone, Copy, Debug, Default)]
pub struct IommuMap {
    pub rid_base: u32,
    pub smmu: u32,
    pub sid_base: u32,
    pub len: u32,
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
    pub iommu_map: [IommuMap; MAX_IOMMU_MAP],
    pub iommu_count: usize,
    /// `msi-map` (та же раскладка: RID → DeviceID у ITS с `phandle`) и его маска.
    pub msi_mask: u32,
    pub msi_map: [IommuMap; MAX_IOMMU_MAP],
    pub msi_count: usize,
    /// `dma-coherent`: DMA функций за мостом когерентен с кэшами ЦП.
    pub coherent: bool,
}

/// Запись карты RID (`iommu-map`, `msi-map`) для `rid`: (`phandle` контроллера, номер).
/// Поверх маски из DT — `aid.pci_rid_mask` отладочного ядра.
fn map_rid(map: &[IommuMap], mask: u32, rid: u32) -> Option<(u32, u32)> {
    let rid = rid & mask & crate::bootargs::pci_rid_mask().unwrap_or(u32::MAX);
    map.iter()
        .find(|m| rid.wrapping_sub(m.rid_base) < m.len)
        .map(|m| (m.smmu, m.sid_base.wrapping_add(rid - m.rid_base)))
}

impl PciHost {
    /// StreamID функции с RID `rid` и `phandle` её SMMU; `None` — функция мимо SMMU.
    pub fn stream(&self, rid: u32) -> Option<(u32, u32)> {
        map_rid(&self.iommu_map[..self.iommu_count], self.iommu_mask, rid)
    }

    /// DeviceID функции у ITS (`msi-map`); `None` — MSI функции некуда слать.
    pub fn device_id(&self, rid: u32) -> Option<u32> {
        map_rid(&self.msi_map[..self.msi_count], self.msi_mask, rid).map(|(_, id)| id)
    }
}

/// Карта RID из свойства (четвёрки ячеек: RID, `phandle`, номер — одна ячейка, длина).
fn read_rid_map(node: &aid_fdt::Node<'static>, name: &str, out: &mut [IommuMap]) -> usize {
    let Some(map) = node.property(name) else {
        return 0;
    };
    let mut c = map.cells();
    let mut n = 0;
    while n < out.len() {
        let (Some(rid_base), Some(smmu), Some(sid_base), Some(len)) =
            (c.next(), c.next(), c.next(), c.next())
        else {
            break;
        };
        out[n] = IommuMap {
            rid_base,
            smmu,
            sid_base,
            len,
        };
        n += 1;
    }
    n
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
        if n == MAX_SMMUS {
            break;
        }
        if !node.is_compatible("arm,smmu-v3") || !node.is_enabled() {
            continue;
        }
        let Some((base, size)) = node.reg().next().filter(|&(_, size)| size != 0) else {
            continue;
        };
        let mut s = Smmu {
            base,
            size,
            phandle: node.phandle().unwrap_or(0),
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
        // Шин не больше, чем покрывает окно ECAM (1 МиБ на шину).
        let buses = (ecam_size >> 20).min(256) as u32;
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
        h.bus_end = end.min(start + buses - 1).min(255) as u8;
        // `ranges`: (флаги, адрес PCI — 2 ячейки) (адрес ЦП) (размер).
        let (child, parent) = (node.cells(), node.parent_cells());
        if let Some(ranges) = node.property("ranges")
            && child.address == 3
        {
            let entry = (child.address + parent.address + child.size) as usize * 4;
            for chunk in ranges.value.chunks_exact(entry.max(4)) {
                let flags = aid_fdt::read_cells(&chunk[0..4], 1) as u32;
                let pci = aid_fdt::read_cells(&chunk[4..12], 2);
                let pa_end = 12 + parent.address as usize * 4;
                let cpu = aid_fdt::read_cells(&chunk[12..pa_end], parent.address as usize);
                let size = aid_fdt::read_cells(&chunk[pa_end..], child.size as usize);
                let w = PciWindow { pci, cpu, size };
                match (flags >> 24) & 3 {
                    2 if h.mem32.size == 0 && flags & (1 << 30) == 0 => h.mem32 = w,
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
        h.iommu_count = read_rid_map(&node, "iommu-map", &mut h.iommu_map);
        h.msi_count = read_rid_map(&node, "msi-map", &mut h.msi_map);
        out[n] = h;
        n += 1;
    }
    (out, n)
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
