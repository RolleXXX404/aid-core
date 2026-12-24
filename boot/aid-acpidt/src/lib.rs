// SPDX-License-Identifier: Apache-2.0
//! Мост ACPI → DT (ADR 044). Прошивка в режиме ACPI (на Orange Pi 6 Plus — «System Table
//! Selection») DT не даёт; ядро же разбирает только DT. Загрузчик строит из таблиц ACPI
//! минимальное дерево, которое ядру нужно для старта: ЦП-ядра и GIC (MADT), таймер (GTDT),
//! консоль PL011 (SPCR, иначе DBG2; `aid.uart=` поверх), PSCI (FADT). Память ядро и так
//! берёт из карты UEFI (BootInfo). Из статических описаний в DSDT берём virtio-mmio и
//! прерывание выбранной консоли. Сегменты и окна PCIe сверяются с MCFG, маршруты
//! DMA и MSI даёт IORT. Домены близости читаем из SRAT (ADR 064).
//! Таблицы — недоверенный ввод: границы и
//! арифметика проверяются, паник нет.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]

mod aml;
pub use aml::UsbController;
mod gtdt;
pub use gtdt::Watchdog;
mod nvs;
mod pci;
mod srat;

pub use nvs::nvs_byte_address;

/// Окно в физическую память прошивки: `None` — адрес не годится. Тексты ошибок — для
/// консоли UEFI, по-английски (кириллицу она не покажет).
pub type Phys<'a> = &'a dyn Fn(u64, usize) -> Option<&'static [u8]>;

const MAX_CPUS: usize = 256;
const HEADER: usize = 36;
/// ППИ таймеров по SBSA — если GTDT номер не дал: защищённый, обычный, виртуальный, EL2.
const DEFAULT_TIMER_PPI: [u32; 4] = [13, 14, 11, 10];
const GIC_PHANDLE: u32 = 1;
/// Фазандлы ЦП-ядер (для `cpu-map`): `CPU_PHANDLE + номер`.
const CPU_PHANDLE: u32 = 0x100;
/// Контроллеров ITS не больше (MADT, тип 0x0F).
const MAX_ITS: usize = 8;
const ITS_PHANDLE: u32 = 0x10;
/// Глубина обхода родителей в PPTT: недоверенные смещения могут замкнуться в цикл.
const PPTT_DEPTH: usize = 8;

/// Место ЦП-ядра в топологии из PPTT (номера — по порядку первого появления).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Topo {
    socket: u16,
    cluster: u16,
    core: u16,
    /// Номер аппаратного потока в ядре (SMT); `None` — ядро без потоков.
    thread: Option<u16>,
}

/// Что загрузчик узнал из таблиц.
pub struct Acpi<'a> {
    oem: [u8; 14],
    cpus: [u64; MAX_CPUS],
    /// ACPI Processor UID каждого ЦП-ядра (GICC): по нему PPTT ссылается на ЦП-ядро.
    uids: [u32; MAX_CPUS],
    ncpus: usize,
    /// Топология из PPTT (ADR 051); `false` — PPTT нет или он противоречив: `cpu-map` не выводится,
    /// ядро угадывает кластеры по MPIDR.
    topo: [Topo; MAX_CPUS],
    has_topo: bool,
    /// Контроллеры ITS (MADT): MSI для PCIe.
    its: [u64; MAX_ITS],
    its_ids: [u32; MAX_ITS],
    nits: usize,
    gic_version: u8,
    gicd: u64,
    /// GICv2: интерфейс ЦП-ядра (из GICC); GICv3: участок редистрибьюторов.
    gicc: u64,
    gicr: Option<(u64, u64)>,
    /// GICv3 без структуры GICR: адреса редистрибьюторов из GICC (наименьший, наибольший).
    gicr_span: Option<(u64, u64)>,
    /// GICv3: итоговый участок редистрибьюторов (из GICR или из GICC).
    redist: (u64, u64),
    timers: [(u32, u32); 4],
    watchdog: Option<Watchdog>,
    uart: Option<(u64, u32)>,
    uart_from: &'static str,
    devices: aml::Devices,
    mcfg: Option<&'a [u8]>,
    iort: Option<&'a [u8]>,
    srat: Option<&'a [u8]>,
    psci: Option<bool>,
    /// PMU из GICC (Performance Interrupt GSIV, смещение 20): `Some(Some(gsiv))` — у всех включённых ЦП-ядер
    /// одно и то же, `Some(None)` — у всех есть, но разные (SPI на ЦП-ядро), `None` — хоть у
    /// одного нет: прошивка PMU не отдаёт, и ядро его не трогает (доступ может перехватываться).
    pmu: Option<Option<u32>>,
    pmu_seen: bool,
}

fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    u64::from(u32_at(b, off)) | (u64::from(u32_at(b, off + 4)) << 32)
}

/// Таблица ACPI по адресу: длина из заголовка в разумных пределах, сумма байтов — ноль.
fn table(phys: Phys, addr: u64) -> Option<&'static [u8]> {
    let head = phys(addr, HEADER)?;
    let len = u32_at(head, 4) as usize;
    if !(HEADER..=1 << 20).contains(&len) {
        return None;
    }
    let t = phys(addr, len)?;
    (t.iter().fold(0u8, |s, &b| s.wrapping_add(b)) == 0).then_some(t)
}

/// Разобрать таблицы ACPI от RSDP (ACPI 2.0+: через XSDT).
pub fn parse(phys: Phys, rsdp: u64) -> Result<Acpi<'static>, &'static str> {
    parse_with_nvs(phys, rsdp, |_, _, _| None)
}

/// Вариант для загрузчика. Чтение NVS отдельно от доступа к таблицам:
/// проверка типа и границ области в карте UEFI обязательна.
pub fn parse_with_nvs(
    phys: Phys,
    rsdp: u64,
    read: impl FnMut(u64, usize, usize) -> Option<u8>,
) -> Result<Acpi<'static>, &'static str> {
    let r = phys(rsdp, 36).ok_or("RSDP unreadable")?;
    if &r[..8] != b"RSD PTR " || r[15] < 2 || r.iter().fold(0u8, |s, &b| s.wrapping_add(b)) != 0 {
        return Err("RSDP is not a valid ACPI 2.0+ RSDP");
    }
    let xsdt = table(phys, u64_at(r, 24)).ok_or("XSDT unreadable")?;
    if &xsdt[..4] != b"XSDT" || xsdt.len() < HEADER + 8 {
        return Err("bad XSDT signature");
    }
    let (entries, tail) = xsdt[HEADER..].as_chunks::<8>();
    if !tail.is_empty() {
        return Err("bad XSDT length");
    }
    let records = entries.iter().filter_map(|entry| {
        let addr = u64_at(entry, 0);
        match table(phys, addr) {
            Some(t) => Some(Ok(t)),
            // В испорченной IORT могут быть резервы работающих устройств.
            None if phys(addr, HEADER).is_some_and(|h| h.starts_with(b"IORT")) => {
                Some(Err("unreadable IORT"))
            }
            None => None,
        }
    });
    decode(xsdt, records, |fadt| dsdt(phys, fadt), read)
}

/// Собранная aid-boot копия XSDT, необязательная DSDT, затем таблицы XSDT.
/// Физические указатели из файла никогда не используются как адреса хоста.
pub fn parse_dump(
    mut data: &[u8],
    read: impl FnMut(u64, usize, usize) -> Option<u8>,
) -> Result<Acpi<'_>, &'static str> {
    let mut parts = [&[][..]; 64];
    let mut n = 0;
    while !data.is_empty() {
        let head = data.get(..HEADER).ok_or("truncated ACPI header")?;
        let len = u32_at(head, 4) as usize;
        if !(HEADER..=1 << 20).contains(&len) {
            return Err("invalid table length");
        }
        let t = data.get(..len).ok_or("truncated table")?;
        if t.iter().fold(0u8, |s, &b| s.wrapping_add(b)) != 0 {
            return Err("invalid table checksum");
        }
        *parts.get_mut(n).ok_or("too many tables")? = t;
        n += 1;
        data = &data[len..];
    }
    let (xsdt, mut tables) = parts[..n].split_first().ok_or("empty ACPI dump")?;
    if !xsdt.starts_with(b"XSDT") || xsdt.len() < HEADER + 8 {
        return Err("missing XSDT");
    }
    let mut aml = None;
    if let Some((first, rest)) = tables.split_first()
        && first.starts_with(b"DSDT")
    {
        aml = Some(*first);
        tables = rest;
    }
    if xsdt.len() != HEADER + tables.len() * 8
        || tables
            .iter()
            .any(|t| t.starts_with(b"DSDT") || t.starts_with(b"XSDT"))
        || tables.iter().filter(|t| t.starts_with(b"FACP")).count() > 1
    {
        return Err("inconsistent table directory");
    }
    decode(xsdt, tables.iter().copied().map(Ok), |_| aml, read)
}

fn decode<'a>(
    xsdt: &[u8],
    tables: impl Iterator<Item = Result<&'a [u8], &'static str>>,
    lookup_dsdt: impl Fn(&[u8]) -> Option<&'a [u8]>,
    mut read: impl FnMut(u64, usize, usize) -> Option<u8>,
) -> Result<Acpi<'a>, &'static str> {
    let mut a = Acpi {
        oem: [b' '; 14],
        cpus: [0; MAX_CPUS],
        uids: [0; MAX_CPUS],
        ncpus: 0,
        topo: [Topo::default(); MAX_CPUS],
        has_topo: false,
        its: [0; MAX_ITS],
        its_ids: [0; MAX_ITS],
        nits: 0,
        gic_version: 0,
        gicd: 0,
        gicc: 0,
        gicr: None,
        gicr_span: None,
        redist: (0, 0),
        timers: [(0, 0); 4],
        watchdog: None,
        pmu: None,
        pmu_seen: false,
        uart: None,
        uart_from: "",
        devices: aml::Devices::default(),
        mcfg: None,
        iort: None,
        srat: None,
        psci: None,
    };
    a.oem[..6].copy_from_slice(&xsdt[10..16]);
    a.oem[6..].copy_from_slice(&xsdt[16..24]);
    let mut madt = false;
    let mut gtdt_seen = false;
    let mut dbg2 = None;
    let mut pptt = None;
    for t in tables {
        let t = t?;
        match &t[..4] {
            // Вторая MADT — не повод раздвоить ЦП-ядра.
            b"APIC" if !madt => {
                madt = true;
                a.madt(t);
            }
            b"GTDT" => {
                a.watchdog = if gtdt_seen { None } else { gtdt::watchdog(t) };
                gtdt_seen = true;
                if t.len() >= 80 {
                    for (k, slot) in a.timers.iter_mut().enumerate() {
                        *slot = (u32_at(t, 48 + 8 * k), u32_at(t, 52 + 8 * k));
                    }
                }
            }
            // Интерфейс PL011 (3) или SBSA (0x0d, 0x0e — подмножество PL011); адрес — в
            // системной памяти.
            // Адрес 0 — перенаправление консоли выключено.
            b"SPCR"
                if t.len() >= 58
                    && matches!(t[36], 0x03 | 0x0d | 0x0e)
                    && t[40] == 0
                    && u64_at(t, 44) != 0 =>
            {
                let gsiv = if t[52] & 8 != 0 { u32_at(t, 54) } else { 0 };
                a.uart = Some((u64_at(t, 44), gsiv));
            }
            // Консоль отладчика — запасной источник, если SPCR нет: эталонная прошивка CIX
            // снимает SPCR перед загрузкой ОС, а DBG2 указывает на её собственную консоль.
            b"DBG2" if dbg2.is_none() => dbg2 = dbg2_uart(t),
            // Топология — после MADT (ЦП-ядра по UID): XSDT может перечислять таблицы в любом порядке.
            b"PPTT" if pptt.is_none() => pptt = Some(t),
            b"MCFG" if a.mcfg.is_none() => a.mcfg = Some(t),
            b"IORT" if a.iort.is_none() => a.iort = Some(t),
            b"IORT" => return Err("multiple IORTs"),
            b"SRAT" if a.srat.is_none() => a.srat = Some(t),
            // ARM_BOOT_ARCH: бит 0 — PSCI, бит 1 — вызов через HVC.
            b"FACP" if t.len() >= 131 => {
                let arch = u16_at(t, 129);
                a.psci = (arch & 1 != 0).then_some(arch & 2 != 0);
                if let Some(t) = lookup_dsdt(t) {
                    a.devices.wide = t[8] >= 2;
                    if &t[10..24] == b"CIXTEKSKY1EDK2" {
                        a.devices.read_sky1(&t[HEADER..], &mut read);
                    } else {
                        a.devices.read(&t[HEADER..]);
                    }
                }
            }
            _ => {}
        }
    }
    if !madt {
        return Err("no MADT");
    }
    if a.uart.is_some() {
        a.uart_from = "SPCR";
    } else if let Some(base) = dbg2 {
        a.uart = Some((base, 0));
        a.uart_from = "DBG2";
    }
    if let Some((base, 0)) = a.uart {
        a.uart = Some((base, a.devices.pl011_irq(base).unwrap_or(0)));
    }
    if a.gicd == 0 || a.ncpus == 0 {
        return Err("MADT has no GICD or CPUs");
    }
    if let Some(t) = pptt {
        a.has_topo = a.pptt(t).is_some();
    }
    match a.gic_version {
        2 if a.gicc == 0 => return Err("MADT has no GICv2 CPU interface"),
        3 | 4 => {
            a.redist = a.redist_range().ok_or("MADT has no usable GICv3 redistributors")?;
        }
        1 | 2 => {}
        _ => return Err("unknown GIC version in MADT"),
    }
    Ok(a)
}

/// Первый последовательный порт PL011/SBSA в DBG2 с адресом в системной памяти.
fn dbg2_uart(t: &[u8]) -> Option<u64> {
    if t.len() < 44 {
        return None;
    }
    let mut off = u32_at(t, 36) as usize;
    for _ in 0..u32_at(t, 40).min(64) {
        let e = t.get(off..off + 22)?;
        let len = usize::from(u16_at(e, 1));
        if len < 22 {
            return None;
        }
        let e = t.get(off..off.checked_add(len)?)?;
        let (port, sub, gas_at) = (u16_at(e, 12), u16_at(e, 14), usize::from(u16_at(e, 18)));
        if port == 0x8000 && matches!(sub, 0x03 | 0x0d | 0x0e) && e[3] >= 1 {
            let gas = e.get(gas_at..gas_at + 12)?;
            let base = u64_at(gas, 4);
            if gas[0] == 0 && base != 0 {
                return Some(base);
            }
        }
        off = off.checked_add(len)?;
    }
    None
}

/// Таблицы из XSDT (с верной длиной и суммой), по порядку.
fn tables<'a>(phys: Phys<'a>, xsdt: &'static [u8]) -> impl Iterator<Item = &'static [u8]> + 'a {
    (0..(xsdt.len() - HEADER) / 8).filter_map(move |i| table(phys, u64_at(xsdt, HEADER + i * 8)))
}

fn dsdt(phys: Phys, fadt: &[u8]) -> Option<&'static [u8]> {
    let x = if fadt.len() >= 148 { u64_at(fadt, 140) } else { 0 };
    let addr = if x != 0 { x } else { u64::from(u32_at(fadt.get(..44)?, 40)) };
    if addr == 0 {
        return None;
    }
    table(phys, addr).filter(|d| d.starts_with(b"DSDT"))
}

/// Таблицы для сохранения на томе (разбор на хосте, если мост откажет): XSDT, всё, на что
/// она ссылается, и DSDT — на неё ссылается FADT (`X_DSDT`, смещение 140; старое поле — 40),
/// а не XSDT; в ней `_CRS` консоли и PCIe.
pub fn raw_tables<'a>(
    phys: Phys<'a>,
    rsdp: u64,
) -> Option<impl Iterator<Item = &'static [u8]> + 'a> {
    let r = phys(rsdp, 36)?;
    if &r[..8] != b"RSD PTR " || r[15] < 2 {
        return None;
    }
    let xsdt = table(phys, u64_at(r, 24)).filter(|x| &x[..4] == b"XSDT" && x.len() >= HEADER)?;
    let dsdt = tables(phys, xsdt)
        .find(|t| &t[..4] == b"FACP")
        .and_then(|f| dsdt(phys, f));
    // DSDT — сразу за XSDT: при обрезке по числу частей она ценнее прочих.
    Some(core::iter::once(xsdt).chain(dsdt).chain(tables(phys, xsdt)))
}

impl Acpi<'_> {
    /// Хостовая диагностика. Записи MCFG до пересечения с _STA, _CRS
    /// и IORT. База в таблице задана относительно шины 0.
    pub fn ecam_ranges(&self) -> impl Iterator<Item = (u16, u8, u8, u64)> + '_ {
        self.mcfg
            .and_then(|b| b.get(44..))
            .filter(|b| b.len().is_multiple_of(16))
            .unwrap_or_default()
            .as_chunks::<16>()
            .0
            .iter()
            .map(|b| (u16_at(b, 8), b[10], b[11], u64_at(b, 0)))
    }

    pub fn usb(&self) -> impl Iterator<Item = &UsbController> {
        self.devices.usb.iter().flatten()
    }

    pub fn watchdog(&self) -> Option<Watchdog> {
        self.watchdog
    }

    pub fn cpus(&self) -> &[u64] {
        &self.cpus[..self.ncpus]
    }

    pub fn oem(&self) -> &[u8; 14] {
        &self.oem
    }

    fn madt(&mut self, t: &[u8]) {
        let mut bad_its = false;
        let mut off = 44;
        while off + 2 <= t.len() {
            let (kind, len) = (t[off], usize::from(t[off + 1]));
            if len < 2 || off + len > t.len() {
                break;
            }
            let e = &t[off..off + len];
            match kind {
                // GICC: включённые ЦП-ядра (флаг 0), MPIDR, интерфейс GICv2, редистрибьютор.
                0x0b if len >= 76 && u32_at(e, 12) & 1 != 0 => {
                    let gsiv = u32_at(e, 20);
                    self.pmu = match (self.pmu_seen, self.pmu, gsiv) {
                        (_, _, 0) | (true, None, _) => None,
                        (false, _, g) => Some(Some(g)),
                        (true, Some(Some(prev)), g) if prev == g => Some(Some(g)),
                        (true, Some(_), _) => Some(None),
                    };
                    self.pmu_seen = true;
                    let mpidr = u64_at(e, 68) & 0xff_00ff_ffff;
                    if self.ncpus < MAX_CPUS && !self.cpus[..self.ncpus].contains(&mpidr) {
                        self.cpus[self.ncpus] = mpidr;
                        self.uids[self.ncpus] = u32_at(e, 8);
                        self.ncpus += 1;
                    }
                    if self.gicc == 0 {
                        self.gicc = u64_at(e, 32);
                    }
                    let r = u64_at(e, 60);
                    if r != 0 {
                        let (lo, hi) = self.gicr_span.unwrap_or((r, r));
                        self.gicr_span = Some((lo.min(r), hi.max(r)));
                    }
                }
                0x0c if len >= 24 => {
                    self.gicd = u64_at(e, 8);
                    self.gic_version = e[20];
                }
                // GIC ITS: ID, базовый адрес (кадры управления и трансляции — 128 КиБ).
                0x0f if len >= 20 => {
                    let base = u64_at(e, 8);
                    if self.nits < MAX_ITS
                        && base != 0
                        && base.is_multiple_of(0x1_0000)
                        && base.checked_add(0x2_0000).is_some()
                        && self.its[..self.nits]
                            .iter()
                            .all(|b| b.abs_diff(base) >= 0x2_0000)
                        && !self.its_ids[..self.nits].contains(&u32_at(e, 4))
                    {
                        self.its[self.nits] = base;
                        self.its_ids[self.nits] = u32_at(e, 4);
                        self.nits += 1;
                    } else {
                        bad_its = true;
                    }
                }
                0x0f => bad_its = true,
                // GICR: первый участок; смежные с ним сливаются. Ядро обходит одно окно до
                // `GICR_TYPER.Last` — несмежный участок оно бы не нашло всё равно.
                0x0e if len >= 16 && u32_at(e, 12) != 0 => {
                    let (base, size) = (u64_at(e, 4), u64::from(u32_at(e, 12)));
                    self.gicr = match self.gicr {
                        None => Some((base, size)),
                        Some((b, s)) if b.checked_add(s) == Some(base) => {
                            Some(s.checked_add(size).map_or((b, s), |t| (b, t)))
                        }
                        keep => keep,
                    };
                }
                _ => {}
            }
            off += len;
        }
        // Неоднозначные адреса или идентификаторы не дают выбрать
        // контроллер по IORT. Обычные линии GIC остаются доступны.
        if bad_its {
            self.nits = 0;
        }
        // Версия 0 — «по регистрам»: есть редистрибьюторы — значит, GICv3.
        if self.gic_version == 0 {
            self.gic_version = if self.gicr.is_some() || self.gicr_span.is_some() { 3 } else { 2 };
        }
    }

    /// Топология из PPTT (ACPI 6.2+, «Processor Properties Topology Table»): узлы процессорной
    /// иерархии (тип 0) — лист с действительным UID — ЦП-ядро из MADT (или поток, если флаг
    /// «поток»: тогда ядро — его родитель); ближайший предок ядра, не являющийся пакетом, —
    /// кластер; предок с флагом «физический пакет» — сокет. Таблица недоверенная: смещения
    /// проверяются, обход родителей ограничен `PPTT_DEPTH`; ЦП-ядро без листа, два ЦП-ядра в
    /// одном месте, битый узел — `None` (топологии нет, ядро угадает по MPIDR).
    fn pptt(&mut self, t: &[u8]) -> Option<()> {
        const PACKAGE: u32 = 1 << 0;
        const UID_VALID: u32 = 1 << 1;
        const THREAD: u32 = 1 << 2;
        const LEAF: u32 = 1 << 3;
        // Узел процессорной иерархии по смещению: (флаги, родитель, UID).
        let node = |off: u32| -> Option<(u32, u32, u32)> {
            let off = usize::try_from(off).ok()?;
            let len = usize::from(*t.get(off + 1)?);
            (off >= HEADER && t[off] == 0 && len >= 20 && off.checked_add(len)? <= t.len())
                .then(|| (u32_at(t, off + 4), u32_at(t, off + 8), u32_at(t, off + 12)))
        };
        let n = self.ncpus;
        let mut leaf = [0u32; MAX_CPUS];
        let mut off = HEADER;
        while off + 2 <= t.len() {
            let len = usize::from(t[off + 1]);
            if len < 2 || off + len > t.len() {
                break;
            }
            if let Some((flags, _, uid)) = node(off as u32)
                && flags & (LEAF | UID_VALID) == LEAF | UID_VALID
            {
                for (slot, &u) in leaf[..n].iter_mut().zip(&self.uids[..n]) {
                    if u == uid {
                        *slot = off as u32;
                    }
                }
            }
            off += len;
        }
        // Ключи мест: смещения узлов пакета, кластера и ядра, признак потока.
        let mut keys = [(0u32, 0u32, 0u32, false); MAX_CPUS];
        for (k, &l) in keys[..n].iter_mut().zip(&leaf[..n]) {
            let (flags, parent, _) = node(l)?;
            let thread = flags & THREAD != 0;
            let (core, mut up) = if thread { (parent, node(parent)?.1) } else { (l, parent) };
            let mut chain = [0u32; PPTT_DEPTH];
            let mut depth = 0;
            let mut package_found = false;
            while up != 0 && depth < PPTT_DEPTH {
                let (f, p, _) = node(up)?;
                chain[depth] = up;
                depth += 1;
                if f & PACKAGE != 0 {
                    package_found = true;
                    break;
                }
                up = p;
            }
            // Ни пакета, ни корня за `PPTT_DEPTH` шагов — цикл родителей или неправдоподобная
            // глубина: таблица битая.
            if !package_found && up != 0 {
                return None;
            }
            let package = if depth == 0 { 0 } else { chain[depth - 1] };
            let cluster = if depth >= 2 { chain[0] } else { package };
            *k = (package, cluster, core, thread);
        }
        // Номера по порядку первого появления; потоки — по порядку в ядре.
        let index = |list: &[u32], key: u32| list.iter().position(|&x| x == key);
        let (mut packages, mut clusters, mut cores) = ([0u32; MAX_CPUS], [0u32; MAX_CPUS], [0u32; MAX_CPUS]);
        let (mut np, mut nc, mut nk) = (0, 0, 0);
        let mut threads = [0u16; MAX_CPUS];
        for (slot, &(package, cluster, core, thread)) in self.topo[..n].iter_mut().zip(&keys[..n]) {
            let socket = index(&packages[..np], package).unwrap_or_else(|| {
                packages[np] = package;
                np += 1;
                np - 1
            });
            let cl = index(&clusters[..nc], cluster).unwrap_or_else(|| {
                clusters[nc] = cluster;
                nc += 1;
                nc - 1
            });
            let co = index(&cores[..nk], core).unwrap_or_else(|| {
                cores[nk] = core;
                nk += 1;
                nk - 1
            });
            let th = thread.then(|| {
                threads[co] += 1;
                threads[co] - 1
            });
            *slot = Topo {
                socket: socket as u16,
                cluster: cl as u16,
                core: co as u16,
                thread: th,
            };
        }
        // Два ЦП-ядра в одном ядре без потоков — PPTT противоречив.
        for i in 0..n {
            for j in i + 1..n {
                let (a, b) = (self.topo[i], self.topo[j]);
                if a.core == b.core && (a.thread.is_none() || b.thread.is_none()) {
                    return None;
                }
            }
        }
        Some(())
    }

    /// Участок редистрибьюторов GICv3: структура GICR или охват адресов из GICC (последний
    /// редистрибьютор — с кадрами vLPI GICv4: 256 КиБ).
    fn redist_range(&self) -> Option<(u64, u64)> {
        if let Some(r) = self.gicr {
            return Some(r);
        }
        let (lo, hi) = self.gicr_span?;
        Some((lo, (hi - lo).checked_add(0x4_0000)?))
    }

    /// Дерево для ядра в `out`; длина блоба.
    pub fn build_dt(&self, out: &mut [u8]) -> Result<usize, &'static str> {
        self.build_dt_with_pci(out, None)
    }

    /// При явной сверке ECAM передаём функции EFI_PCI_IO этого запуска.
    pub fn build_dt_with_pci(
        &self,
        out: &mut [u8],
        pci: Option<aid_bootinfo::board::Inventory<'_>>,
    ) -> Result<usize, &'static str> {
        let mut w = Writer::new(out);
        let numa = self.srat.and_then(|t| {
            srat::Affinity::read(t, &self.uids[..self.ncpus], &self.its_ids[..self.nits])
        });
        let mut name = Name::new();
        w.begin("");
        w.cells("#address-cells", &[2]);
        w.cells("#size-cells", &[2]);
        let mut model = *b"ACPI: ..............";
        model[6..].copy_from_slice(&self.oem);
        w.strs("model", &[core::str::from_utf8(trim_str(&model)).unwrap_or("ACPI")]);
        w.strs("compatible", &["aid,acpi"]);
        w.cells("interrupt-parent", &[GIC_PHANDLE]);

        w.begin("chosen");
        if let Some(entries) = pci {
            w.prop(aid_bootinfo::board::PCI_PROPERTY, entries.bytes());
        }
        if let Some((base, _)) = self.uart {
            w.strs("stdout-path", &[name.at("/serial@", base).as_str()]);
        }
        w.end();

        if let Some(hvc) = self.psci {
            w.begin("psci");
            w.strs("compatible", &["arm,psci-1.0", "arm,psci-0.2"]);
            w.strs("method", &[if hvc { "hvc" } else { "smc" }]);
            w.end();
        }

        w.begin("cpus");
        w.cells("#address-cells", &[2]);
        w.cells("#size-cells", &[0]);
        for (i, &mpidr) in self.cpus[..self.ncpus].iter().enumerate() {
            w.begin(name.at("cpu@", mpidr).as_str());
            w.strs("device_type", &["cpu"]);
            w.strs("compatible", &["arm,armv8"]);
            w.cells("reg", &[(mpidr >> 32) as u32, mpidr as u32]);
            if self.psci.is_some() {
                w.strs("enable-method", &["psci"]);
            }
            w.cells("phandle", &[CPU_PHANDLE + i as u32]);
            if let Some(id) = numa.as_ref().and_then(|a| a.cpus[i]) {
                w.cells("numa-node-id", &[id]);
            }
            w.end();
        }
        if self.has_topo {
            self.cpu_map(&mut w);
        }
        w.end();

        w.begin(name.at("interrupt-controller@", self.gicd).as_str());
        if self.gic_version >= 3 {
            let (rbase, rsize) = self.redist;
            w.strs("compatible", &["arm,gic-v3"]);
            w.reg(&[(self.gicd, 0x1_0000), (rbase, rsize)]);
        } else {
            w.strs("compatible", &["arm,gic-400"]);
            w.reg(&[(self.gicd, 0x1000), (self.gicc, 0x2000)]);
        }
        w.cells("#interrupt-cells", &[3]);
        w.prop("interrupt-controller", &[]);
        w.cells("phandle", &[GIC_PHANDLE]);
        // ITS — дочерними узлами GIC (как в DT Linux): MSI функций PCIe.
        if self.gic_version >= 3 && self.nits > 0 {
            w.cells("#address-cells", &[2]);
            w.cells("#size-cells", &[2]);
            w.prop("ranges", &[]);
            for (i, &base) in self.its[..self.nits].iter().enumerate() {
                w.begin(name.at("msi-controller@", base).as_str());
                w.strs("compatible", &["arm,gic-v3-its"]);
                w.prop("msi-controller", &[]);
                w.cells("#msi-cells", &[1]);
                w.cells("phandle", &[ITS_PHANDLE + i as u32]);
                if let Some(id) = numa.as_ref().and_then(|a| a.its[i]) {
                    w.cells("numa-node-id", &[id]);
                }
                w.reg(&[(base, 0x2_0000)]);
                w.end();
            }
        }
        w.end();

        w.begin("timer");
        w.strs("compatible", &["arm,armv8-timer"]);
        let mut irqs = [0u32; 12];
        for (k, &(gsiv, flags)) in self.timers.iter().enumerate() {
            let ppi = if (16..32).contains(&gsiv) { gsiv - 16 } else { DEFAULT_TIMER_PPI[k] };
            // GTDT: бит 0 — фронт, бит 1 — активный низкий. DT: 1/2 — фронт, 4/8 — уровень.
            let trigger = match (flags & 1 != 0, flags & 2 != 0) {
                (true, false) => 1,
                (true, true) => 2,
                (false, false) => 4,
                (false, true) => 8,
            };
            irqs[3 * k..3 * k + 3].copy_from_slice(&[1, ppi, trigger]);
        }
        w.cells("interrupts", &irqs);
        w.end();

        // PMU — только описанный прошивкой у каждого ЦП-ядра (ADR 052): без узла ядро его не
        // трогает. Общий PPI — в `interrupts` (уровень).
        if let Some(gsiv) = self.pmu {
            w.begin("pmu");
            w.strs("compatible", &["arm,armv8-pmuv3"]);
            if let Some(g) = gsiv.filter(|g| (16..32).contains(g)) {
                w.cells("interrupts", &[1, g - 16, 4]);
            }
            w.end();
        }

        if let Some((base, gsiv)) = self.uart {
            w.begin(name.at("serial@", base).as_str());
            w.strs("compatible", &["arm,pl011", "arm,primecell"]);
            w.reg(&[(base, 0x1000)]);
            if (32..1020).contains(&gsiv) {
                w.cells("interrupts", &[0, gsiv - 32, 4]);
            }
            w.end();
        }
        if let Some(a) = &numa {
            a.write_memory(&mut w);
        }
        self.devices.write(&mut w);
        if let Some(iort) = self.iort {
            let mcfg = self.mcfg.filter(|_| self.gic_version >= 3).unwrap_or_default();
            pci::write(&mut w, &self.devices.roots, mcfg, iort, &self.its_ids[..self.nits])?;
        }
        w.end();
        w.finish()
    }

    /// `cpu-map` (DT binding cpus/cpu-map): socketN / clusterN / coreN [/ threadN] → `cpu`.
    /// ЦП-ядра — по местам (сокет, кластер, ядро, поток); узлы открываются и закрываются при
    /// смене места — без рекурсии.
    fn cpu_map(&self, w: &mut Writer<'_>) {
        let n = self.ncpus;
        let mut order = [0u16; MAX_CPUS];
        for (i, o) in order[..n].iter_mut().enumerate() {
            *o = i as u16;
        }
        order[..n].sort_unstable_by_key(|&i| {
            let t = self.topo[usize::from(i)];
            (t.socket, t.cluster, t.core, t.thread)
        });
        let mut name = Name::new();
        w.begin("cpu-map");
        let mut open: Option<Topo> = None;
        for &i in &order[..n] {
            let t = self.topo[usize::from(i)];
            let phandle = CPU_PHANDLE + u32::from(i);
            // Закрыть, что сменилось: ядро, затем кластер, затем сокет.
            if let Some(o) = open {
                let socket = o.socket != t.socket;
                let cluster = socket || o.cluster != t.cluster;
                if cluster || o.core != t.core {
                    w.end();
                }
                if cluster {
                    w.end();
                }
                if socket {
                    w.end();
                }
            }
            let fresh_socket = open.is_none_or(|o| o.socket != t.socket);
            let fresh_cluster = fresh_socket || open.is_some_and(|o| o.cluster != t.cluster);
            let fresh_core = fresh_cluster || open.is_some_and(|o| o.core != t.core);
            if fresh_socket {
                w.begin(name.num("socket", u64::from(t.socket)).as_str());
            }
            if fresh_cluster {
                w.begin(name.num("cluster", u64::from(t.cluster)).as_str());
            }
            if fresh_core {
                w.begin(name.num("core", u64::from(t.core)).as_str());
            }
            match t.thread {
                Some(th) => {
                    w.begin(name.num("thread", u64::from(th)).as_str());
                    w.cells("cpu", &[phandle]);
                    w.end();
                }
                None => w.cells("cpu", &[phandle]),
            }
            open = Some(t);
        }
        if open.is_some() {
            w.end();
            w.end();
            w.end();
        }
        w.end();
    }

    /// Топология из PPTT разобрана (будет `cpu-map`).
    pub fn has_topology(&self) -> bool {
        self.has_topo
    }

    /// Консоль ядра: адрес и откуда он (`SPCR`, `DBG2`, `aid.uart`).
    pub fn uart(&self) -> Option<(u64, &'static str)> {
        self.uart.map(|(base, _)| (base, self.uart_from))
    }

    /// GSIV прерывания консоли (SPCR, DSDT или `aid.uart_irq`); `None` — без прерывания: тогда порт
    /// — только журнал ядра, оболочке на нём (режим службы, ADR 047) ввода не получить.
    pub fn uart_irq(&self) -> Option<u32> {
        self.uart.map(|(_, irq)| irq).filter(|&irq| irq != 0)
    }

    /// Консоль, заданная вручную (`aid.uart=` в параметрах): таблицы прошивки могут указывать
    /// на порт, не выведенный на разъём платы.
    pub fn set_uart(&mut self, base: u64) {
        self.uart = Some((base, self.devices.pl011_irq(base).unwrap_or(0)));
        self.uart_from = "aid.uart";
    }

    /// Прерывание консоли вручную (`aid.uart_irq=<GSIV>`): без него ввод с порта (оболочка в
    /// режиме службы) не работает, а SPCR, где оно записано, у прошивки может не быть.
    pub fn set_uart_irq(&mut self, gsiv: u32) {
        if let Some((_, irq)) = self.uart.as_mut() {
            *irq = gsiv;
        }
    }

    /// Без консоли (`aid.uart=off`): порт, чьё чтение вешает шину, ограничение ожидания в ядре
    /// не спасёт.
    pub fn clear_uart(&mut self) {
        self.uart = None;
    }
}

/// Имя модели: только печатный ASCII (OEM-поля таблиц — недоверенные байты), без хвоста.
fn trim_str(b: &[u8]) -> &[u8] {
    let end = b.iter().position(|c| !(b' '..=b'~').contains(c)).unwrap_or(b.len());
    let b = &b[..end];
    let end = b.iter().rposition(|&c| c != b' ' && c != b'.').map_or(0, |i| i + 1);
    &b[..end]
}

/// Имя узла с адресом: `префикс` + шестнадцатеричное число, с завершающим нулём.
struct Name {
    buf: [u8; 48],
    len: usize,
}

impl Name {
    fn new() -> Name {
        Name { buf: [0; 48], len: 0 }
    }

    fn at(&mut self, prefix: &str, value: u64) -> &Name {
        self.buf[..prefix.len()].copy_from_slice(prefix.as_bytes());
        let mut len = prefix.len();
        let digits = (64 - value.leading_zeros()).div_ceil(4).max(1);
        for d in (0..digits).rev() {
            self.buf[len] = b"0123456789abcdef"[(value >> (4 * d)) as usize & 15];
            len += 1;
        }
        self.buf[len] = 0;
        self.len = len;
        self
    }

    /// `префикс` + десятичное число (`cluster12`).
    fn num(&mut self, prefix: &str, value: u64) -> &Name {
        self.buf[..prefix.len()].copy_from_slice(prefix.as_bytes());
        let mut len = prefix.len();
        let mut tmp = [0u8; 20];
        let mut i = tmp.len();
        let mut v = value;
        loop {
            i -= 1;
            tmp[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.buf[len..len + tmp.len() - i].copy_from_slice(&tmp[i..]);
        len += tmp.len() - i;
        self.buf[len] = 0;
        self.len = len;
        self
    }

    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("?")
    }
}

/// Запись FDT (версия 17): блок структуры пишется сразу на место в `out`, строки копятся
/// отдельно и встают за ним в `finish`.
struct Writer<'a> {
    out: &'a mut [u8],
    pos: usize,
    strings: [u8; 768],
    slen: usize,
    full: bool,
}

const FDT_HEADER: usize = 40;
const RSVMAP: usize = 16;

impl<'a> Writer<'a> {
    fn new(out: &'a mut [u8]) -> Writer<'a> {
        Writer {
            out,
            pos: FDT_HEADER + RSVMAP,
            strings: [0; 768],
            slen: 0,
            full: false,
        }
    }

    fn put(&mut self, bytes: &[u8]) {
        let end = self.pos + bytes.len();
        if end > self.out.len() {
            self.full = true;
            return;
        }
        self.out[self.pos..end].copy_from_slice(bytes);
        self.pos = end;
    }

    fn pad(&mut self) {
        while !self.pos.is_multiple_of(4) && !self.full {
            self.put(&[0]);
        }
    }

    fn token(&mut self, t: u32) {
        self.put(&t.to_be_bytes());
    }

    fn begin(&mut self, name: &str) {
        self.token(1);
        self.put(name.as_bytes());
        self.put(&[0]);
        self.pad();
    }

    fn end(&mut self) {
        self.token(2);
    }

    /// Смещение имени свойства в блоке строк (одинаковые имена — одна запись).
    fn string(&mut self, name: &str) -> u32 {
        let n = name.as_bytes();
        let mut off = 0;
        while off < self.slen {
            let end = off + self.strings[off..self.slen].iter().position(|&b| b == 0).unwrap_or(0);
            if &self.strings[off..end] == n {
                return off as u32;
            }
            off = end + 1;
        }
        if self.slen + n.len() + 1 > self.strings.len() {
            self.full = true;
            return 0;
        }
        self.strings[self.slen..self.slen + n.len()].copy_from_slice(n);
        let at = self.slen;
        self.slen += n.len() + 1;
        at as u32
    }

    fn prop(&mut self, name: &str, value: &[u8]) {
        let nameoff = self.string(name);
        self.token(3);
        self.put(&(value.len() as u32).to_be_bytes());
        self.put(&nameoff.to_be_bytes());
        self.put(value);
        self.pad();
    }

    /// Строковое свойство: строки с завершающими нулями подряд.
    fn strs(&mut self, name: &str, list: &[&str]) {
        let nameoff = self.string(name);
        let len: usize = list.iter().map(|s| s.len() + 1).sum();
        self.token(3);
        self.put(&(len as u32).to_be_bytes());
        self.put(&nameoff.to_be_bytes());
        for s in list {
            self.put(s.as_bytes());
            self.put(&[0]);
        }
        self.pad();
    }

    fn cells(&mut self, name: &str, cells: &[u32]) {
        debug_assert!(self.pos.is_multiple_of(4));
        let nameoff = self.string(name);
        self.token(3);
        self.put(&((cells.len() * 4) as u32).to_be_bytes());
        self.put(&nameoff.to_be_bytes());
        for c in cells {
            self.put(&c.to_be_bytes());
        }
    }

    /// `reg` при `#address-cells = #size-cells = 2`.
    fn reg(&mut self, pairs: &[(u64, u64)]) {
        let mut cells = [0u32; 8];
        for (i, &(base, size)) in pairs.iter().take(2).enumerate() {
            cells[4 * i..4 * i + 4].copy_from_slice(&[
                (base >> 32) as u32,
                base as u32,
                (size >> 32) as u32,
                size as u32,
            ]);
        }
        self.cells("reg", &cells[..4 * pairs.len().min(2)]);
    }

    fn finish(mut self) -> Result<usize, &'static str> {
        self.token(9);
        let struct_end = self.pos;
        let strings = self.strings;
        self.put(&strings[..self.slen]);
        if self.full {
            return Err("device tree buffer too small");
        }
        let total = self.pos;
        let header = [
            0xd00d_feed,
            total as u32,
            (FDT_HEADER + RSVMAP) as u32,
            struct_end as u32,
            FDT_HEADER as u32,
            17,
            16,
            0,
            self.slen as u32,
            (struct_end - FDT_HEADER - RSVMAP) as u32,
        ];
        for (i, v) in header.iter().enumerate() {
            self.out[4 * i..4 * i + 4].copy_from_slice(&v.to_be_bytes());
        }
        self.out[FDT_HEADER..FDT_HEADER + RSVMAP].fill(0);
        Ok(total)
    }
}

#[cfg(test)]
mod tests;
