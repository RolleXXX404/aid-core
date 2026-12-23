// SPDX-License-Identifier: Apache-2.0
//! Конфигурационное пространство PCIe через ECAM (раздел 12.6). Шиной распоряжается сервис
//! в EL0 (`pcid`, ADR 035): через `Mmio` моста он пишет конфигурацию (под фильтром ядра,
//! `dev`) и регистрирует функции (`PCI_ATTACH`). Ядру ECAM нужен для регистрации — оно само
//! меряет BAR функции, — для MSI, для включения памяти и DMA функции при её взятии и для
//! самопроверки SMMU. Окнами пересылки корневых портов управляет
//! dev::bridge под блокировкой хоста (ADR 076).
#![forbid(unsafe_code)]

use aid_abi::pci::{BarIo, Probe};

use crate::mmio::Window;
use crate::platform::PciHost;

pub const COMMAND: usize = 0x04;
pub const CMD_MEMORY: u32 = 1 << 1;
pub const CMD_MASTER: u32 = 1 << 2;
/// Запрет INTx: у функции с MSI линия не нужна.
const CMD_INTX_OFF: u32 = 1 << 10;
/// Слово COMMAND/STATUS: у функции есть список capability (бит 4 состояния).
const STATUS_CAPS: u32 = 1 << (16 + 4);
const CAPS_PTR: usize = 0x34;
const CAP_MSI: u32 = 0x05;
/// Message Control MSI (старшие 16 бит первого слова capability).
const MSI_ENABLE: u32 = 1 << 16;
const MSI_64BIT: u32 = 1 << (16 + 7);
const MSI_MME: u32 = 0b111 << (16 + 4);
pub const CLASS: usize = 0x08;
pub const HEADER: usize = 0x0c;
pub const BAR0: usize = 0x10;
/// Класс «мост к хосту»: его не раздают.
pub const CLASS_HOST_BRIDGE: u32 = 0x0600;
/// Доступ ядра к BAR конкретной функции под блокировкой моста.
struct Config<'a> {
    ecam: &'a Ecam,
    f: Bdf,
}

impl BarIo for Config<'_> {
    fn read(&self, i: usize) -> Option<u32> {
        Some(self.ecam.read32(self.f, BAR0 + 4 * i))
    }

    fn write(&self, i: usize, value: u32) -> bool {
        self.ecam.write32(self.f, BAR0 + 4 * i, value);
        true
    }
}

/// Адрес функции на шине.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bdf {
    pub bus: u8,
    pub dev: u8,
    pub func: u8,
}

impl Bdf {
    /// Идентификатор запросчика (RID): шина, устройство, функция.
    pub const fn rid(self) -> u32 {
        ((self.bus as u32) << 8) | ((self.dev as u32) << 3) | self.func as u32
    }

    pub const fn from_rid(rid: u32) -> Bdf {
        Bdf {
            bus: (rid >> 8) as u8,
            dev: ((rid >> 3) & 0x1f) as u8,
            func: (rid & 7) as u8,
        }
    }
}

/// Конфигурация всех шин моста (окно ECAM, 1 МиБ на шину).
#[derive(Clone, Copy)]
pub struct Ecam {
    win: Window,
    host: PciHost,
}

impl Ecam {
    pub fn map(host: &PciHost) -> Option<Ecam> {
        if !host.ecam.is_multiple_of(4) {
            return None;
        }
        let buses = u64::from(host.bus_end.checked_sub(host.bus_start)?) + 1;
        Some(Ecam {
            win: Window::map(host.ecam, buses << 20)?,
            host: *host,
        })
    }

    /// Размер окна, байт.
    pub fn size(&self) -> u64 {
        (u64::from(self.host.bus_end - self.host.bus_start) + 1) << 20
    }

    /// Смещение в окне; функция вне шин моста — `None`.
    fn off(&self, f: Bdf, reg: usize) -> Option<usize> {
        let bus = f.bus.checked_sub(self.host.bus_start)?;
        (f.bus <= self.host.bus_end && f.dev < 32 && f.func < 8 && reg < 4096).then_some(
            ((bus as usize) << 20) | ((f.dev as usize) << 15) | ((f.func as usize) << 12) | reg,
        )
    }

    /// Слово конфигурации; функции нет — все единицы, как у шины.
    pub fn read32(&self, f: Bdf, reg: usize) -> u32 {
        self.off(f, reg).map_or(u32::MAX, |o| self.win.read32(o))
    }

    pub fn write32(&self, f: Bdf, reg: usize, v: u32) {
        if let Some(o) = self.off(f, reg) {
            self.win.write32(o, v);
        }
    }

    /// Слово по смещению в окне (запрос сервиса шины; смещение выровнено и в окне —
    /// проверяет вызывающий).
    pub fn read_off(&self, off: usize) -> u32 {
        self.win.read32(off)
    }

    pub fn write_off(&self, off: usize, v: u32) {
        self.win.write32(off, v);
    }

    /// Функция 0 с идентификаторами производителя и устройства на первой шине.
    pub fn find(&self, vendor: u16, device: u16) -> Option<Bdf> {
        let want = (u32::from(device) << 16) | u32::from(vendor);
        (0..32)
            .map(|dev| Bdf {
                bus: self.host.bus_start,
                dev,
                func: 0,
            })
            .find(|&f| self.read32(f, 0) == want)
    }

    /// Ядро повторяет замер всех BAR, не принимая размеры от сервиса шины.
    pub fn probe(&self, f: Bdf) -> Option<Probe> {
        Probe::read(&Config { ecam: self, f })
    }

    pub fn probe_port(&self, f: Bdf) -> Option<Probe> {
        Probe::read_port(&Config { ecam: self, f })
    }

    /// Декодирование портов ввода-вывода и INTx на вторичной шине не используются.
    /// Старшее слово состояния сбрасывается записью единиц.
    pub fn quiet(&self, f: Bdf) -> bool {
        let cmd = self.read32(f, COMMAND) & 0xffff;
        self.write32(f, COMMAND, (cmd & !7) | CMD_INTX_OFF);
        self.read32(f, COMMAND) & 7 == 0
    }

    pub fn port(&self, f: Bdf) -> Option<aid_abi::pci::bridge::RootPort> {
        aid_abi::pci::bridge::RootPort::inspect(|reg| Some(self.read32(f, reg)))
    }

    pub fn single(&self, f: Bdf) -> bool {
        f.dev == 0
            && f.func == 0
            && aid_abi::pci::bridge::single_endpoint(
                self.read32(f, 0),
                self.read32(f, HEADER),
                self.read32(f, CLASS),
            )
    }

    /// Самопроверка с edu, единственный BAR0 в 32-битном окне.
    pub fn assign_bar0(&self, f: Bdf) -> Option<(u64, u64)> {
        let w = self.host.mem32;
        let probe = self.probe(f)?;
        let bar = probe.bars()[0];
        if bar.wide || bar.size == 0 {
            return None;
        }
        let pci = w.pci.checked_next_multiple_of(bar.size)?;
        let top = pci.checked_add(bar.size)?;
        if top > w.pci.checked_add(w.size)? || top > 1 << 32 {
            return None;
        }
        self.write32(f, BAR0, pci as u32);
        Some((w.cpu.checked_add(pci - w.pci)?, bar.size))
    }

    /// Смещение capability `id` в конфигурации функции. Список строит устройство
    /// (недоверенное): шагов не больше, чем помещается capability в 256 байт.
    fn find_cap(&self, f: Bdf, id: u32) -> Option<usize> {
        if self.read32(f, COMMAND) & STATUS_CAPS == 0 {
            return None;
        }
        let mut ptr = (self.read32(f, CAPS_PTR) & 0xfc) as usize;
        for _ in 0..48 {
            if ptr < 0x40 {
                return None;
            }
            let v = self.read32(f, ptr);
            if v & 0xff == id {
                return Some(ptr);
            }
            ptr = ((v >> 8) & 0xfc) as usize;
        }
        None
    }

    /// Включить MSI функции: одно сообщение — `data` по адресу `addr`; INTx запрещён.
    /// `false` — у функции нет MSI или адрес не помещается (MSI только 32-битный).
    pub fn msi_enable(&self, f: Bdf, addr: u64, data: u16) -> bool {
        let Some(cap) = self.find_cap(f, CAP_MSI) else {
            return false;
        };
        let ctl = self.read32(f, cap);
        let wide = ctl & MSI_64BIT != 0;
        if !wide && addr >> 32 != 0 {
            return false;
        }
        self.write32(f, cap + 4, addr as u32);
        if wide {
            self.write32(f, cap + 8, (addr >> 32) as u32);
            self.write32(f, cap + 0xc, u32::from(data));
        } else {
            self.write32(f, cap + 8, u32::from(data));
        }
        // Одно сообщение (MME = 0) и разрешение — последним.
        self.write32(f, cap, (ctl & !MSI_MME) | MSI_ENABLE);
        let cmd = self.read32(f, COMMAND) & 0xffff;
        self.write32(f, COMMAND, cmd | CMD_INTX_OFF);
        true
    }

    /// Выключить MSI функции.
    pub fn msi_disable(&self, f: Bdf) {
        if let Some(cap) = self.find_cap(f, CAP_MSI) {
            let ctl = self.read32(f, cap);
            self.write32(f, cap, ctl & !MSI_ENABLE);
        }
    }

    /// Повторное включение памяти за портом не должно оживлять
    /// оставленные прошивкой MSI-X, MSI или Expansion ROM.
    pub fn quiet_endpoint(&self, f: Bdf) -> bool {
        if !self.quiet(f) || self.read32(f, 0x30) & 1 != 0 {
            return false;
        }
        for (id, enable) in [(CAP_MSI, MSI_ENABLE), (0x11, 1 << 31)] {
            if let Some(at) = self.find_cap(f, id) {
                let old = self.read32(f, at);
                if old & enable != 0 {
                    self.write32(f, at, old & !enable);
                    if self.read32(f, at) & enable != 0 {
                        return false;
                    }
                }
            }
        }
        true
    }

    /// Разрешить функции память (`memory`) и DMA (`master`) или запретить их.
    pub fn enable(&self, f: Bdf, memory: bool, master: bool) {
        // Состояние (старшие 16 бит) — «запись единицы сбрасывает»: не трогать.
        let mut cmd = self.read32(f, COMMAND) & 0xffff & !(CMD_MEMORY | CMD_MASTER);
        if memory {
            cmd |= CMD_MEMORY;
        }
        if master {
            cmd |= CMD_MASTER;
        }
        self.write32(f, COMMAND, cmd);
    }
}
