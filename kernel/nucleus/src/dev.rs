// SPDX-License-Identifier: Apache-2.0
//! Устройства для драйверов EL0 (раздел 12, веха M3.3, ADR 033–035).
//!
//! Список устройств: из DT (virtio-mmio), мосты PCIe (`device::PCI_HOST`: окно ECAM — для
//! сервиса шины) и функции PCIe, которые сервис шины зарегистрировал (`PCI_ATTACH`).
//! Корневую capability `Devices` получает init, а с ней — право брать устройства
//! (`DEVICE_CLAIM`). Взятое устройство даёт capability:
//! - `Mmio` — доступ ровно к его областям (`MMIO_READ`/`MMIO_WRITE`, Device-nGnRE; номер
//!   области — в старших битах смещения, у функции PCIe — номер BAR). У virtio-mmio окна
//!   устройств по 0x200 байт делят страницу, и отображение страницы открыло бы драйверу
//!   чужие регистры — поэтому доступ через вызовы.
//! - `Interrupt` — прерывание, привязанное к уведомлению или порту; деактивирует его драйвер
//!   (`IRQ_ACK`), ядро только сбрасывает приоритет (12.1). У функции PCIe это
//!   MSI или MSI-X через ITS или GICv2m, с отдельной целью для каждого события.
//!   Для обоих механизмов подтверждение в контроллере делает ядро.
//! - `DmaDomain` — у устройства за SMMU: его DMA идёт только через домен (`dma`, 12.5);
//!   устройство снова свободно, когда ушли все три capability.
//!
//! Мост PCIe (ADR 035): запись конфигурации через его `Mmio` идёт под блокировкой моста
//! через фильтр — функцию, зарегистрированную как устройство, сервис шины не пишет, а биты
//! «память» и «DMA» команды не ставит никому: их включает ядро, когда функцию берёт драйвер.
//! Регистрация (`PCI_ATTACH`) под той же блокировкой меряет BAR сама, сверяет их с обоими
//! окнами моста и с областями других функций, выключает функции декодирование, DMA и MSI —
//! так две декодирующие функции не перекрываются, а устройство не получит DMA в обход домена.
//!
//! `Dma` даёт устройствам вне SMMU физические адреса страниц объектов памяти: драйвер с
//! этой capability входит в TCB («доверенный DMA», 12.5).

#![forbid(unsafe_code)]
mod bridge;
mod messages;
mod observe;
pub use messages::Request as IrqRequest;

use core::sync::atomic::{AtomicUsize, Ordering};

use aid_abi::{Error, pci};
use aid_abi::device::{PCI, PCI_HOST, REGION_SHIFT};

use crate::irq::its;
use crate::kprintln;
use crate::lock::SpinLock;
use crate::mmio::Window;
use crate::pcie::{self, Bdf, Ecam};
use crate::platform::{Device, Io, MAX_PCI_HOSTS, PciHost, PciWindow, Platform};
use crate::port::Target;
use crate::racy::InitCell;
use crate::{dma, irq, smmu};

/// Устройств в списке: из DT (`platform::MAX_DEVICES`), мосты и функции PCIe.
pub const MAX: usize = 64;
const REGIONS: usize = aid_abi::device::REGIONS as usize;

/// Область регистров: физический адрес, размер, окно в ядре.
#[derive(Clone, Copy, Debug)]
pub struct Region {
    pub base: u64,
    pub size: u64,
    window: Option<Window>,
}

impl Region {
    const NONE: Region = Region {
        base: 0,
        size: 0,
        window: None,
    };
}

/// Функция PCIe в списке устройств.
#[derive(Clone, Copy, Debug)]
pub struct Pci {
    /// Номер моста и RID функции.
    pub host: u8,
    pub rid: u32,
    /// Корневой порт всей ветви, включая внутренние порты коммутаторов.
    pub port: Option<Bdf>,
    /// Идентификаторы: `vendor | device << 16`.
    pub ids: u32,
    /// SMMU функции и StreamID у неё (`iommu-map`: phandle и номер) — как в описании, даже
    /// если та SMMU не запущена; `None` — функция мимо SMMU.
    pub stream: Option<(u32, u32)>,
    /// Пара (phandle ITS, DeviceID) из `msi-map`.
    pub devid: Option<(u32, u32)>,
    /// Проверенные при регистрации смещения MSI и защищённых областей MSI-X.
    messages: pci::msi::Interrupts,
}

/// Устройство в списке ядра: описание (вид, первая область, линия прерывания), его области
/// и, у функции PCIe, её адрес на шине; у моста — его номер.
#[derive(Clone, Copy, Debug)]
pub struct Entry {
    pub dev: Device,
    pub pci: Option<Pci>,
    pub bridge: Option<u8>,
    pub regions: [Region; REGIONS],
}

/// Мост PCIe с ECAM и двумя окнами памяти, отображёнными целиком при загрузке.
/// Для назначения BAR таблицы ядра менять не требуется.
#[derive(Clone, Copy)]
pub struct Host {
    pub ecam: Ecam,
    pub host: PciHost,
    mem32: Option<Window>,
    mem64: Option<Window>,
}

/// Взятость устройства: capabilities на регистры и на прерывание, привязка прерывания.
/// Устройство свободно, только когда обе capability ушли, привязка снята и домен DMA
/// разобран, — всё под одной блокировкой, так что новый владелец не застанет недоделанную
/// уборку.
struct Claim {
    mmio_refs: u32,
    irq_refs: u32,
    /// При неподтверждённом выключении пути сохраняем занятыми и
    /// функцию, и её идентификаторы до следующей загрузки.
    held: bool,
    /// Домен DMA устройства (номер), пока не разобран.
    dma: Option<u32>,
    /// Разрешение на прямой DMA проверено при этом DEVICE_CLAIM.
    trusted_dma: bool,
    /// Цель линии SPI. У MSI и MSI-X своей ссылкой владеет каждый LPI.
    target: Option<Target>,
    /// Общая ITT и векторы функции PCI с первой привязки прерывания.
    msi: Option<messages::Group>,
    /// Кто взял (`DEVICE_CLAIM`) — для снимка (ADR 060); свободное — `None`.
    by: Option<crate::process::Ident>,
}

impl Claim {
    const fn free(&self) -> bool {
        !self.held && self.mmio_refs == 0 && self.irq_refs == 0 && self.dma.is_none()
    }
}

/// Записи списка: каждая заполняется один раз (при загрузке или регистрации функции).
static ENTRIES: [InitCell<Entry>; MAX] = [const { InitCell::new() }; MAX];
/// Следующий свободный номер.
static NEXT: AtomicUsize = AtomicUsize::new(0);
static CLAIMS: [SpinLock<Claim>; MAX] = [const {
    SpinLock::ranked(
        crate::lock::rank::CLAIM,
        Claim {
            mmio_refs: 0,
            irq_refs: 0,
            held: false,
            dma: None,
            trusted_dma: false,
            target: None,
            msi: None,
            by: None,
        },
    )
}; MAX];
/// Общий с соседями путь DMA, StreamID или DeviceID связывают
/// устройства транзитивно. Занятие снимается только после разбора.
static GROUPS: SpinLock<pci::topology::Groups> = SpinLock::ranked(
    crate::lock::rank::PCI_GROUPS, pci::topology::Groups::EMPTY,
);
static HOSTS: InitCell<[Option<Host>; MAX_PCI_HOSTS]> = InitCell::new();
/// Блокировки мостов: регистрация функций и запись конфигурации сервисом шины.
static HOST_LOCKS: [SpinLock<bridge::Fabric>; MAX_PCI_HOSTS] =
    [const { SpinLock::ranked(crate::lock::rank::PCI_HOST, bridge::Fabric::new()) }; MAX_PCI_HOSTS];

/// Внести запись; её номер. Номер занимается после всех проверок: дыр в списке нет.
fn publish(e: Entry) -> Option<u32> {
    // До init пишет только BSP. Все последующие записи идут через
    // publish_pci под GROUPS. Читатель не увидит незаполненный слот.
    let i = NEXT.load(Ordering::Acquire);
    ENTRIES.get(i)?.set(e).ok()?;
    NEXT.store(i + 1, Ordering::Release);
    Some(i as u32)
}

/// Окна MMIO не должны давать драйверам ОЗУ, ECAM, регистры ядра или
/// чужие устройства. Концы диапазонов считаем без переполнения.
fn overlaps(a: u64, n: u64, b: u64, m: u64) -> bool {
    n != 0 && m != 0 && if a <= b { b - a < n } else { a - b < m }
}

fn ecam_size(host: &PciHost) -> u64 {
    (u64::from(host.bus_end - host.bus_start) + 1) << 20
}

/// Проверка до доступа к ECAM и до назначения BAR. Учитываем и
/// контроллеры, которые в итоге останутся под управлением прошивки.
fn reserved(p: &Platform, io: &Io, base: u64, size: u64) -> bool {
    io.v2m
        .is_some_and(|f| overlaps(base, size, f.base, aid_fdt::v2m::SIZE))
        || reserved_platform(p, io, base, size)
}

fn reserved_platform(p: &Platform, io: &Io, base: u64, size: u64) -> bool {
    let clash = |a, n| overlaps(base, size, a, n);
    base.checked_add(size).is_none()
        || p.memory().iter().any(|&(a, n)| clash(a, n))
        || p.memlog.is_some_and(|(a, n)| clash(a, n))
        || p.fb.is_some_and(|fb| clash(fb.base, fb.size))
        || p.devices.iter().any(|d| clash(d.base, d.size))
        || io.smmus().iter().any(|s| clash(s.base, s.size))
        || p.gic.is_some_and(|g| {
            clash(g.dist, g.dist_size)
                || clash(g.cpu_or_redist, g.cpu_or_redist_size)
                || !g.its.valid()
                || g.its
                    .iter()
                    .any(|its| clash(its.base, aid_hwgraph::msi::SIZE))
        })
}

/// Оставляем в описании только окна, целиком отображённые до запуска SMP.
/// Разные мосты могут иметь одинаковые адреса на шине, но не у ЦП.
fn map_window(
    p: &Platform,
    io: &Io,
    index: usize,
    low: Option<PciWindow>,
    w: PciWindow,
) -> Option<Window> {
    let end = w.pci.checked_add(w.size)?;
    if w.size == 0 || !w.cpu.abs_diff(w.pci).is_multiple_of(8) {
        return None;
    }
    let clash = |base, size| overlaps(w.cpu, w.size, base, size);
    if let Some(low) = low {
        if overlaps(w.pci, w.size, low.pci, low.size) || clash(low.cpu, low.size) {
            return None;
        }
    } else if end > 1 << 32 || w.prefetch_only {
        return None;
    }
    if reserved(p, io, w.cpu, w.size)
        || io.pci_hosts().iter().enumerate().any(|(i, h)| {
            clash(h.ecam, ecam_size(h))
                || (i != index && [h.mem32, h.mem64].iter().any(|v| clash(v.cpu, v.size)))
        })
    {
        return None;
    }
    Window::map(w.cpu, w.size)
}

/// Сначала проверить геометрию, затем прочесть диапазон SPI.
pub fn probe_v2m(p: &Platform, io: &Io) -> Option<irq::v2m::Controller> {
    let frame = io.v2m?;
    if !matches!(io.pci_mode, crate::platform::PciMode::Native)
        || reserved_platform(p, io, frame.base, aid_fdt::v2m::SIZE)
        || io.pci_hosts().iter().any(|h| {
            overlaps(h.ecam, ecam_size(h), frame.base, aid_fdt::v2m::SIZE)
                || [h.mem32, h.mem64]
                    .iter()
                    .any(|w| overlaps(w.cpu, w.size, frame.base, aid_fdt::v2m::SIZE))
        })
    {
        return None;
    }
    irq::v2m::probe(frame).ok()
}

fn publish_v2m(
    mut frame: irq::v2m::Controller,
    io: &Io,
    user: &[u32],
) -> Result<(u64, u32, u32, u32), &'static str> {
    // У некоторых машин часть SPI окна совпадает с проводными линиями
    // SMMU. Не открывать окно, пока маскирование не подтверждено.
    for desc in io.smmus() {
        for line in [desc.eventq, desc.gerror] {
            if frame.span().contains(&line) {
                if desc.foreign || !smmu::polled(desc.phandle) {
                    return Err("нет подтверждения отключения IRQ SMMU");
                }
                frame.reserve(line);
            }
        }
    }
    frame.publish(user)
}

/// Записать устройства из DT и мосты PCIe (ECAM и окна памяти — в ядро целиком) —
/// до запуска init, на одном ЦП-ядре (ioremap меняет таблицы ядра). Функции PCIe добавит
/// сервис шины. Сколько записей.
pub fn init(p: &Platform, io: &Io, msi_frame: Option<irq::v2m::Controller>) -> usize {
    let mut devices = p.devices;
    let present = p.device_count.min(devices.len());
    // Заказанное совпадение линий (отладочное ядро, `aid.spi_alias=<k>`): устройство `k` — на
    // SPI устройства `k − 1`, как в DT с двумя узлами на одной линии (AUD2-01).
    if let Some(k) = crate::bootargs::spi_alias().filter(|&k| k >= 1 && k < present) {
        devices[k].intid = devices[k - 1].intid;
    }
    // Линии из DT — недоверенный ввод: устройство на линии ядра или на SPI устройства раньше
    // по списку драйверам не отдаётся (AUD2-01).
    let mut lines = [0u32; crate::platform::MAX_DEVICES];
    for (l, d) in lines.iter_mut().zip(&devices[..present]) {
        *l = d.intid;
    }
    let mut kernel = [0u32; 64];
    let k = irq::kernel_lines(&mut kernel);
    if let Some(frame) = msi_frame {
        match publish_v2m(frame, io, &lines[..present]) {
            Ok((base, first, count, usable)) => kprintln!(
                "@aid:v2m base={base:#x} first={first} count={count} usable={usable} state=ready"
            ),
            Err(reason) => {
                kprintln!("GICv2m пропущен — {reason}");
                kprintln!("@aid:v2m state=blocked");
            }
        }
    }
    let rejected = aid_hwgraph::irqlines::conflicts(&lines[..present], &kernel[..k]);
    for (n, d) in devices.iter().take(present).enumerate() {
        if rejected & (1 << n) != 0 {
            kprintln!(
                "Устройство {:#x}: SPI {} уже занят (ядром или другим устройством) — драйверам не отдаётся",
                d.base,
                d.intid
            );
            kprintln!("@aid:irq-conflict base={:#x} intid={}", d.base, d.intid);
            continue;
        }
        let mut regions = [Region::NONE; REGIONS];
        regions[0] = Region {
            base: d.base,
            size: d.size,
            window: Window::map(d.base, d.size),
        };
        let _ = publish(Entry {
            dev: *d,
            pci: None,
            bridge: None,
            regions,
        });
    }
    if let crate::platform::PciMode::Observe(inventory) = io.pci_mode {
        observe::compare(p, io, inventory);
        let _ = HOSTS.set([None; MAX_PCI_HOSTS]);
        return count();
    }
    let mut hosts = [None; MAX_PCI_HOSTS];
    for (h, host) in io.pci_hosts().iter().enumerate() {
        let mut host = *host;
        if ecam_conflict(p, io, h, &host)
            || p.fb.is_some_and(|fb| {
                [host.mem32, host.mem64]
                    .iter()
                    .any(|w| overlaps(w.cpu, w.size, fb.base, fb.size))
            })
        {
            kprintln!("@aid:pci-skip host={h} reason=overlap");
            continue;
        }
        let mem32 = map_window(p, io, h, None, host.mem32);
        if mem32.is_none() {
            host.mem32 = PciWindow::default();
        }
        let mem64 = map_window(p, io, h, Some(host.mem32), host.mem64);
        if mem64.is_none() {
            host.mem64 = PciWindow::default();
        }
        let Some(ecam) = Ecam::map(&host) else {
            continue;
        };
        if !HOST_LOCKS[h].lock().prepare(&ecam, &host) {
            kprintln!("@aid:pci-skip host={h} reason=firmware-route");
            continue;
        }
        hosts[h] = Some(Host {
            ecam,
            host,
            mem32,
            mem64,
        });
        // Доступ к конфигурации — через `Ecam` с фильтром: окна в ядре у записи нет.
        let mut regions = [Region::NONE; REGIONS];
        regions[0] = Region {
            base: host.ecam,
            size: ecam.size(),
            window: None,
        };
        let _ = publish(Entry {
            dev: Device {
                kind: PCI_HOST,
                base: host.ecam,
                size: ecam.size(),
                ..Device::EMPTY
            },
            pci: None,
            bridge: Some(h as u8),
            regions,
        });
    }
    let _ = HOSTS.set(hosts);
    count()
}

/// Два перекрывающихся ECAM дали бы независимые блокировки одного
/// маршрута. Проверка обязательна и для режима чтения.
fn ecam_conflict(p: &Platform, io: &Io, h: usize, host: &PciHost) -> bool {
    let size = ecam_size(host);
    reserved(p, io, host.ecam, size)
        || io.pci_hosts().iter().enumerate().any(|(i, other)| {
            (i != h && overlaps(host.ecam, size, other.ecam, ecam_size(other)))
                || [other.mem32, other.mem64]
                    .iter()
                    .any(|w| overlaps(host.ecam, size, w.cpu, w.size))
        })
}

/// Записей в списке.
pub fn count() -> usize {
    NEXT.load(Ordering::Acquire).min(MAX)
}

/// Запись устройства `i` (номер — от программы: `DEVICE_INFO`, `DEVICE_CLAIM`, AUD-05).
pub fn info(i: u32) -> Option<Entry> {
    ENTRIES
        .get(crate::arch::index_nospec(u64::from(i), ENTRIES.len())?)?
        .get()
        .copied()
}

impl Host {
    /// Самопроверка edu использует уже отображённое младшее окно хоста.
    pub fn bar0(&self, pa: u64, size: u64) -> Option<Window> {
        if size < 0xa0 || !pa.is_multiple_of(8) {
            return None;
        }
        self.mem32?
            .subwindow(pa.checked_sub(self.host.mem32.cpu)?, size)
    }
}

/// Отображённые корни для самопроверки SMMU. После отказа отображения
/// одного ECAM в таблице возможен пустой слот перед следующим корнем.
pub fn hosts() -> impl Iterator<Item = &'static Host> {
    HOSTS.get().into_iter().flatten().flatten()
}

/// Мост PCIe `h` (MSI, регистрация функций).
fn host(h: u8) -> Option<Host> {
    HOSTS.get()?.get(h as usize).copied().flatten()
}

/// Под блокировкой взятия. При включении сначала открываем путь
/// до функции, при выключении первой останавливаем саму функцию.
fn pci_enable(i: u32, memory: bool, master: bool) -> bool {
    let Some(pci) = info(i).and_then(|e| e.pci) else {
        return true;
    };
    let Some(h) = host(pci.host) else {
        return false;
    };
    let f = Bdf::from_rid(pci.rid);
    if pci.port.is_none() {
        h.ecam.enable(f, memory, master);
        let expected = (u32::from(memory) << 1) | (u32::from(master) << 2);
        let confirmed = h.ecam.read32(f, pcie::COMMAND) & 6 == expected;
        if !confirmed && memory {
            h.ecam.enable(f, false, false);
        }
        return confirmed;
    }
    HOST_LOCKS[pci.host as usize].lock().enable(&h, pci, memory, master)
}

/// Окна моста (`PCI_HOST_INFO`): что — `pci::WINDOW32`, `WINDOW64` или `BUSES`.
pub fn pci_host_info(i: u32, what: u64) -> Result<(u64, u64, u64), Error> {
    let h = info(i).and_then(|e| e.bridge).ok_or(Error::InvalidArgs)?;
    let host = host(h).ok_or(Error::NotSupported)?.host;
    let w = match what {
        pci::WINDOW32 => host.mem32,
        pci::WINDOW64 => host.mem64,
        pci::BUSES => return Ok((u64::from(host.bus_start), u64::from(host.bus_end), 0)),
        _ => return Err(Error::InvalidArgs),
    };
    Ok((w.pci, w.size, w.flags()))
}

/// Зарегистрировать функцию `rid` моста устройства `i` (`PCI_ATTACH`): BAR ядро меряет само,
/// каждая область памяти должна целиком помещаться в одно окно без пересечений,
/// декодирование, DMA и MSI функции выключены до её взятия. Номер устройства — в ответе.
pub fn pci_attach(i: u32, rid: u32, fault: bool) -> Result<u32, Error> {
    let h = info(i).and_then(|e| e.bridge).ok_or(Error::InvalidArgs)?;
    let host = host(h).ok_or(Error::NotSupported)?;
    let bus = rid >> 8;
    if rid >> 16 != 0 || bus < u32::from(host.host.bus_start) || bus > u32::from(host.host.bus_end)
    {
        return Err(Error::OutOfRange);
    }
    // Карта RID и размеры таблицы SMMU неизменны после загрузки.
    // Не вкладываем блокировку контроллера в блокировку хоста.
    let stream = host.host.stream(rid);
    if bus != u32::from(host.host.bus_start)
        && (!host.host.coherent
            || crate::bootargs::coherent_off()
            || !stream.is_some_and(|(owner, sid)| smmu::supports(owner, sid)))
    {
        return Err(Error::NotSupported);
    }
    let mut fabric = HOST_LOCKS[h as usize].lock();
    if fabric.attached(rid) {
        return Err(Error::AlreadyExists);
    }
    let f = Bdf::from_rid(rid);
    let port = fabric.parent(&host, f)?;
    let ids = host.ecam.read32(f, 0);
    if matches!(ids & 0xffff, 0 | 0xffff) {
        return Err(Error::NotFound);
    }
    let header = (host.ecam.read32(f, pcie::HEADER) >> 16) & 0x7f;
    let class = host.ecam.read32(f, pcie::CLASS) >> 16;
    if header != 0 || class == pcie::CLASS_HOST_BRIDGE || class >> 8 == 3 {
        return Err(Error::BadState);
    }
    let messages = host.ecam.interrupts(f).ok_or(Error::InvalidArgs)?;
    // До замера: функция не декодирует, не ведёт DMA и не шлёт MSI по чужому адресу.
    if port.is_some() {
        if !host.ecam.quiet_endpoint(f) {
            return Err(Error::NotSupported);
        }
    } else {
        host.ecam.enable(f, false, false);
        if !host.ecam.disable_messages(f, messages) {
            return Err(Error::BadState);
        }
    }
    if host.ecam.read32(f, pcie::COMMAND) & (pcie::CMD_MEMORY | pcie::CMD_MASTER) != 0 {
        return Err(Error::BadState);
    }
    let probe = host.ecam.probe(f).ok_or(Error::InvalidArgs)?;
    if messages.msix.is_some_and(|x| !x.valid(&probe.bars().map(|b| b.size)))
        || host.ecam.interrupts(f) != Some(messages)
    {
        return Err(Error::InvalidArgs);
    }
    let windows = pci::Windows {
        low: host.host.mem32.bus_window(),
        high: host.host.mem64.bus_window(),
    };
    let mut regions = [Region::NONE; REGIONS];
    for (b, &bar) in probe.bars().iter().enumerate().filter(|(_, b)| b.size != 0) {
        let pci = probe.address(b).ok_or(Error::InvalidArgs)?;
        let (high, off) = windows
            .offset(pci, bar, probe.prefetch(b))
            .ok_or(Error::OutOfRange)?;
        let (w, mapping) = if high {
            (host.host.mem64, host.mem64)
        } else {
            (host.host.mem32, host.mem32)
        };
        let view = mapping
            .and_then(|m| m.subwindow(off, bar.size))
            .ok_or(Error::OutOfRange)?;
        let base = w.cpu.checked_add(off).ok_or(Error::OutOfRange)?;
        regions[b] = Region {
            base,
            size: bar.size,
            window: Some(view),
        };
    }
    let e = Entry {
        dev: Device {
            kind: PCI,
            base: regions[0].base,
            size: regions[0].size,
            coherent: host.host.coherent,
            ..Device::EMPTY
        },
        pci: Some(Pci {
            host: h,
            rid,
            port,
            ids,
            stream,
            devid: host.host.device_id(rid),
            messages,
        }),
        bridge: None,
        regions,
    };
    fabric.commit(&host, e, &probe, windows, fault)
}

/// Область `r` устройства (`MMIO_REGION`): база и размер (0 — области нет).
pub fn region(i: u32, r: u64) -> Result<(u64, u64), Error> {
    let e = info(i).ok_or(Error::NotFound)?;
    let reg = crate::arch::index_nospec(r, e.regions.len())
        .and_then(|r| e.regions.get(r))
        .ok_or(Error::InvalidArgs)?;
    Ok((reg.base, reg.size))
}

/// DMA устройства когерентен с кэшами ЦП: только такой ядро и разрешает — обслуживания кэшей
/// для DMA нет (ADR 041). `aid.coherent=off` считает некогерентными все.
pub fn coherent(e: &Entry) -> bool {
    e.dev.coherent && !crate::bootargs::coherent_off()
}

/// Признаки устройства для `DEVICE_INFO` (`aid_abi::device::DMA_*`).
pub fn flags(i: u32) -> Option<u64> {
    info(i).map(|e| {
        if coherent(&e) {
            aid_abi::device::DMA_COHERENT
        } else {
            0
        }
    })
}

/// Физические адреса (`DMA_ADDR`) — для устройства `i`: когерентного, не моста и не функции
/// за SMMU (её DMA — только через домен).
pub fn dma_direct(i: u32) -> Result<(), Error> {
    let e = info(i).ok_or(Error::NotFound)?;
    let behind_smmu = e.pci.is_some_and(|p| p.stream.is_some());
    if e.bridge.is_some() || behind_smmu || !coherent(&e) {
        return Err(Error::NotSupported);
    }
    Ok(())
}

/// Взять устройство: capability Mmio и Interrupt — по ссылке, а у устройства за SMMU — ещё
/// домен DMA (его номер в ответе): поток устройства привязан к пустому домену раньше, чем
/// функции PCI разрешён DMA. DMA функции PCI — только явный: через домен запущенной SMMU,
/// а у функции мимо SMMU — по праву доверенного DMA (`trusted`, capability `Dma`), иначе
/// функции разрешена одна память. Функция за SMMU, которую ядро не ведёт (не запустилась,
/// выключена, другая), не берётся: без домена её DMA не ограничить.
pub fn claim(i: u32, trusted: bool, by: crate::process::Ident) -> Result<Option<u32>, Error> {
    let e = info(i).ok_or(Error::NotFound)?;
    // Область без окна в ядре (не отобразилась) — брать нечего. У моста конфигурация идёт
    // через `Ecam`.
    if e.bridge.is_none() && e.regions.iter().any(|r| r.size != 0 && r.window.is_none()) {
        return Err(Error::NotSupported);
    }
    let slot = crate::arch::index_nospec(u64::from(i), CLAIMS.len()).ok_or(Error::NotFound)?;
    let mut c = CLAIMS[slot].lock();
    if !c.free() {
        return Err(Error::Busy);
    }
    // Некогерентной функции DMA не разрешается вовсе: ни домена, ни права DMA (ADR 041).
    let incoherent = !coherent(&e);
    let (sid, master) = match e.pci.map(|p| p.stream) {
        Some(Some(_)) if incoherent => return Err(Error::NotSupported),
        Some(Some((owner, sid))) if smmu::supports(owner, sid) => (Some((owner, sid)), true),
        Some(Some(_)) => return Err(Error::NotSupported),
        Some(None) if trusted && incoherent => return Err(Error::NotSupported),
        Some(None) => (None, trusted),
        None => (None, false),
    };
    take_ids(i, &e)?;
    let domain = match sid
        .map(|(owner, sid)| dma::create(i, owner, sid))
        .transpose()
    {
        Ok(d) => d,
        Err(err) => {
            drop_ids(i);
            return Err(err);
        }
    };
    c.dma = domain;
    c.trusted_dma = trusted && sid.is_none() && master;
    c.by = Some(by);
    // При отказе домен и занятые номера остаются за взятием до release_dma.
    if !pci_enable(i, true, master) {
        if let Some(d) = domain {
            dma::release(d);
        } else {
            on_free(i, &mut c);
        }
        return Err(Error::BadState);
    }
    c.mmio_refs = 1;
    c.irq_refs = 1;
    Ok(domain)
}

/// Устройство освободилось целиком: функции PCI — запретить память и DMA, отпустить номера.
fn on_free(i: u32, c: &mut Claim) {
    if c.mmio_refs == 0 && c.irq_refs == 0 && c.dma.is_none() {
        c.by = None;
        c.trusted_dma = false;
        // Выключить декодирование и DMA нужно и у функции, чей
        // DeviceID придётся удерживать из-за неподтверждённого снятия.
        c.held |= !pci_enable(i, false, false);
        if !c.held {
            // Доступ к общей странице уже снят, а источник выключен.
            if irq::v2m::owned_by(i) {
                irq::v2m::release(i);
            }
            drop_ids(i);
        }
    }
}

/// Устройства за одним корневым портом рассматриваются как одна
/// группа. Отсутствие ACS у коммутатора не даёт оснований разделить
/// владение. Многофункциональный слот на самом корне тоже неделим.
fn related(a: Pci, b: Pci) -> bool {
    let common_path = a.host == b.host && match (a.port, b.port) {
        (Some(p), Some(q)) => p == q,
        (None, None) => a.rid >> 3 == b.rid >> 3,
        _ => false,
    };
    common_path || (a.stream.is_some() && a.stream == b.stream)
        || (a.devid.is_some() && a.devid == b.devid)
}

fn publish_pci(e: Entry) -> Result<u32, Error> {
    let pci = e.pci.ok_or(Error::Internal)?;
    let mut groups = GROUPS.lock();
    let next = count();
    if next == MAX { return Err(Error::NoResources); }
    let mut neighbours = 0u64;
    for j in 0..next {
        if let Some(other) = info(j as u32).and_then(|e| e.pci)
            && related(pci, other)
        {
            neighbours |= 1u64 << j;
        }
    }
    groups.insert(next, neighbours, || {
        publish(e).map(|_| ()).ok_or(Error::NoResources)
    })?;
    Ok(next as u32)
}

/// Маршрут и маска группы в номерах DEVICE_INFO. При регистрации
/// следующих функций маска может расшириться только у свободной группы.
pub fn route(i: u32) -> Result<[u64; 4], Error> {
    let pci = info(i).ok_or(Error::NotFound)?.pci.ok_or(Error::NotSupported)?;
    let depth = HOST_LOCKS[pci.host as usize].lock().depth((pci.rid >> 8) as u8);
    let members = GROUPS.lock().members(i as usize).ok_or(Error::BadState)?;
    Ok([u64::from(pci.rid), pci.port.map_or(0, |p| u64::from(p.rid()) + 1),
        depth as u64, members])
}

fn take_ids(i: u32, e: &Entry) -> Result<(), Error> {
    if e.pci.is_none() { return Ok(()); }
    GROUPS.lock().take(i as usize)
}

fn drop_ids(i: u32) {
    if info(i).is_some_and(|e|e.pci.is_some()) {
        GROUPS.lock().release(i as usize);
    }
}

pub fn retain_mmio(i: u32) {
    if let Some(c) = CLAIMS.get(i as usize) {
        c.lock().mmio_refs += 1;
    }
}

pub fn release_mmio(i: u32) {
    if let Some(c) = CLAIMS.get(i as usize) {
        let mut c = c.lock();
        c.mmio_refs = c.mmio_refs.saturating_sub(1);
        on_free(i, &mut c);
    }
}

/// Домен DMA устройства разобран (`dma::release`).
pub fn release_dma(i: u32, confirmed: bool) {
    if let Some(c) = CLAIMS.get(i as usize) {
        let mut c = c.lock();
        c.held |= !confirmed && irq::v2m::owned_by(i);
        c.dma = None;
        on_free(i, &mut c);
    }
}

pub fn retain_irq(i: u32) {
    if let Some(c) = CLAIMS.get(i as usize) {
        c.lock().irq_refs += 1;
    }
}

/// Последняя capability на прерывание: линия выключается (у функции PCI — MSI и вектор
/// ITS), привязка снимается.
pub fn release_irq(i: u32) {
    let Some(c) = CLAIMS.get(i as usize) else {
        return;
    };
    {
        let mut c = c.lock();
        if c.irq_refs > 1 {
            c.irq_refs -= 1;
            return;
        }
        if c.irq_refs == 0 {
            return;
        }
    }
    // Последняя ссылка: снятие вектора (команды ITS с ожиданием) — в отложенной работе
    // (MDI-12). До него ссылку держит сам разбор (`irq_refs` = 1): устройство не освободится
    // через регистры (`on_free`) раньше снятия вектора.
    IRQ_DYING.fetch_or(1 << i, Ordering::AcqRel);
    crate::cap::note_teardown();
}

/// Линии взятых устройств, ждущие снятия (`release_irq` → `teardown_irqs`).
static IRQ_DYING: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
const _: () = assert!(MAX <= 64);

/// Снять линии, чья последняя ссылка ушла; звать без блокировок.
pub fn teardown_irqs() {
    let mut bits = IRQ_DYING.swap(0, Ordering::AcqRel);
    while bits != 0 {
        let i = bits.trailing_zeros();
        bits &= bits - 1;
        teardown_irq(i);
    }
}

fn teardown_irq(i: u32) {
    let (Some(c), Some(e)) = (CLAIMS.get(i as usize), info(i)) else {
        return;
    };
    // Ссылка разбора остаётся до освобождения каждого вектора. Пока
    // она жива, on_free не сможет вернуть общий DeviceID соседу.
    let (target, messages) = {
        let mut c = c.lock();
        debug_assert_eq!(c.irq_refs, 1, "линия разбирается без ссылки разбора");
        (c.target.take(), c.msi.take())
    };
    let safe = if let Some(group) = messages {
        group.shutdown(i, &e)
    } else {
        if e.dev.intid >= 32 {
            irq::user_unbind(e.dev.intid, i);
        }
        true
    };
    {
        let mut c = c.lock();
        c.irq_refs = 0;
        c.held |= !safe;
        on_free(i, &mut c);
    }
    // Ссылку цели — уже после снятия: обработчик прерывания её больше не увидит.
    if let Some(t) = target {
        t.release();
    }
}

/// Окно области устройства для доступа `width` байт по смещению `off` (номер области — в
/// старших битах): (окно, смещение в нём).
fn window(e: &Entry, off: u64, width: u64) -> Result<(Window, usize), Error> {
    let r = crate::arch::index_nospec(off >> REGION_SHIFT, e.regions.len())
        .and_then(|i| e.regions.get(i))
        .ok_or(Error::OutOfRange)?;
    let off = off & ((1 << REGION_SHIFT) - 1);
    if !matches!(width, 1 | 2 | 4 | 8) || !off.is_multiple_of(width) || !r.base.is_multiple_of(width) {
        return Err(Error::InvalidArgs);
    }
    if off.checked_add(width).is_none_or(|end| end > r.size) {
        return Err(Error::OutOfRange);
    }
    Ok((r.window.ok_or(Error::OutOfRange)?, off as usize))
}

/// Слово конфигурации моста: смещение в окне ECAM, словами по 4 байта.
fn config_off(e: &Entry, off: u64, width: u64) -> Result<(Host, usize), Error> {
    let h = e.bridge.ok_or(Error::Internal)?;
    let host = host(h).ok_or(Error::NotSupported)?;
    if width != 4 || !off.is_multiple_of(4) {
        return Err(Error::InvalidArgs);
    }
    if off.checked_add(4).is_none_or(|end| end > host.ecam.size()) {
        return Err(Error::OutOfRange);
    }
    Ok((host, off as usize))
}

pub fn mmio_read(i: u32, off: u64, width: u64) -> Result<u64, Error> {
    let e = info(i).ok_or(Error::NotFound)?;
    if e.bridge.is_some() {
        let (host, off) = config_off(&e, off, width)?;
        return Ok(u64::from(host.ecam.read_off(off)));
    }
    messages::check_access(&e, off, width)?;
    let (m, off) = window(&e, off, width)?;
    Ok(match width {
        1 => u64::from(m.read8(off)),
        2 => u64::from(m.read16(off)),
        4 => u64::from(m.read32(off)),
        _ => m.read64(off),
    })
}

pub fn mmio_write(i: u32, off: u64, width: u64, value: u64) -> Result<(), Error> {
    let e = info(i).ok_or(Error::NotFound)?;
    if e.bridge.is_some() {
        return config_write(&e, off, width, value);
    }
    // UART консоли (Н2, ADR 059): драйверу — только маска и сброс прерываний приёма, в области 0
    // (смещение — целиком, с номером области). Передатчик — через `CONSOLE_WRITE` (защита строк
    // журнала), настройка порта — у ядра: журнал и отчёт о панике идут туда же. Проверка — после
    // окна: неверные смещение и ширина отвергаются одинаково для всех устройств.
    let full = off;
    messages::check_access(&e, off, width)?;
    let (m, off) = window(&e, off, width)?;
    if e.dev.kind == aid_abi::device::UART_PL011
        && !aid_abi::device::uart_write_allowed(full, width)
    {
        return Err(Error::AccessDenied);
    }
    match width {
        1 => m.write8(off, value as u8),
        2 => m.write16(off, value as u16),
        4 => m.write32(off, value as u32),
        _ => m.write64(off, value),
    }
    Ok(())
}

/// Запись конфигурации сервисом шины — через фильтр, под блокировкой моста (`PCI_ATTACH`
/// не проскочит между проверкой и записью): зарегистрированную функцию не трогать, памяти
/// и DMA никому не включать.
fn config_write(e: &Entry, off: u64, width: u64, value: u64) -> Result<(), Error> {
    let (host, off) = config_off(e, off, width)?;
    let h = e.bridge.ok_or(Error::Internal)?;
    let mut fabric = HOST_LOCKS[h as usize].lock();
    let rid = (u32::from(host.host.bus_start) << 8) + (off >> 12) as u32;
    if fabric.attached(rid) {
        return Err(Error::AccessDenied);
    }
    if off & 0xfff == pcie::COMMAND && value as u32 & (pcie::CMD_MEMORY | pcie::CMD_MASTER) != 0 {
        return Err(Error::AccessDenied);
    }
    let reg = off & 0xfff;
    let f = Bdf::from_rid(rid);
    let header = (host.ecam.read32(f, pcie::HEADER) >> 16) & 0x7f;
    if header != 0 {
        return fabric.configure(&host, f, reg, value as u32);
    }
    let class = host.ecam.read32(f, pcie::CLASS) >> 16;
    if class >> 8 == 3 || class == pcie::CLASS_HOST_BRIDGE {
        return Err(Error::AccessDenied);
    }
    let child = fabric.parent(&host, f)?.is_some();
    let decode = if child { 7 } else { 6 };
    // От сервиса требуются только снятие декодирования и назначение
    // BAR. В частности, ему нельзя включить MSI(-X) до PCI_ATTACH.
    if reg == pcie::COMMAND {
        if child && value & 7 != 0 {
            return Err(Error::AccessDenied);
        }
    } else if !(0x10..0x28).contains(&reg)
        || host.ecam.read32(f, pcie::COMMAND) & decode != 0
    {
        return Err(Error::AccessDenied);
    }
    host.ecam.write_off(off, value as u32);
    Ok(())
}

/// Привязка SPI или одного события PCI. Цель удерживает ссылку.
pub fn irq_bind(i: u32, target: Target, request: IrqRequest) -> Result<Option<Target>, Error> {
    let e = info(i).ok_or(Error::NotFound)?;
    let mut c = CLAIMS[i as usize].lock();
    if e.pci.is_some() {
        return messages::bind(i, &e, &mut c, target, request);
    }
    if request.explicit {
        return Err(Error::NotSupported);
    }
    // Без линии — нечего привязывать.
    if e.dev.intid < 32 {
        return Err(Error::NotSupported);
    }
    // Тип линии — из DT. Для фронта драйвер обязан привязать прерывание до того, как
    // устройство сможет его поднять: фронт, пришедший до включения линии, не повторится.
    irq::user_bind(e.dev.intid, e.dev.edge, target, i)?;
    Ok(c.target.replace(target))
}

pub fn irq_vector_info(i: u32, event: u16, count: bool) -> Result<[u64; 4], Error> {
    let e = info(i).ok_or(Error::NotFound)?;
    let c = CLAIMS[i as usize].lock();
    messages::info(i, &e, &c, event, count)
}

/// Перенос сериализован с выдачей сведений, заменой привязки и снятием
/// устройства. Дескриптор Interrupt удерживается до ответа.
pub fn irq_vector_route(i: u32, event: u16, cpu: usize) -> Result<(), Error> {
    let e = info(i).ok_or(Error::NotFound)?;
    let pci = e.pci.ok_or(Error::NotSupported)?;
    let mut c = CLAIMS[i as usize].lock();
    messages::route(pci, &mut c, event, cpu)
}

/// Линия SPI обычного устройства снова может сработать. У MSI через
/// GICv2m деактивация уже выполнена ядром, у LPI активного состояния нет.
pub fn irq_ack(i: u32) -> Result<(), Error> {
    let e = info(i).ok_or(Error::NotFound)?;
    if e.pci.is_none() && e.dev.intid >= 32 {
        irq::user_ack(e.dev.intid, i);
    }
    Ok(())
}

/// Взятых устройств.
pub fn claimed() -> usize {
    CLAIMS.iter().filter(|c| !c.lock().free()).count()
}

/// Взято ли устройство `i` и кем (снимок, ADR 060); на аварийном пути блокировка не ждётся.
pub fn claim_info(i: u32, crash: bool) -> Result<(bool, Option<crate::process::Ident>), crate::lock::Busy> {
    match CLAIMS.get(i as usize) {
        Some(c) => c.peek(crash, |c| (!c.free(), c.by)),
        None => Ok((false, None)),
    }
}

/// Взятых устройств (снимок): занятое взятие на аварийном пути — `Err(Busy)`.
pub fn claimed_peek(crash: bool) -> Result<usize, crate::lock::Busy> {
    let mut n = 0;
    for c in &CLAIMS[..count().min(MAX)] {
        n += usize::from(c.peek(crash, |c| !c.free())?);
    }
    Ok(n)
}
