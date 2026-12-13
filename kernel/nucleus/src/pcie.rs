// SPDX-License-Identifier: Apache-2.0
//! Конфигурационное пространство PCIe через ECAM (раздел 12.6). Шиной распоряжается сервис
//! в EL0 (`pcid`, ADR 035): через `Mmio` моста он пишет конфигурацию (под фильтром ядра,
//! `dev`) и регистрирует функции (`PCI_ATTACH`). Ядру ECAM нужен для регистрации — оно само
//! меряет BAR функции, — для MSI, для включения памяти и DMA функции при её взятии и для
//! самопроверки SMMU.
#![forbid(unsafe_code)]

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
/// BAR у конечной функции (заголовок типа 0).
pub const BARS: usize = 6;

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

    /// Самопроверка: назначить 32-битному BAR0 адрес в начале 32-битного окна моста;
    /// (адрес ЦП, размер).
    pub fn assign_bar0(&self, f: Bdf) -> Option<(u64, u64)> {
        let w = self.host.mem32;
        let (_, size, wide) = self.size_bar(f, 0)?;
        if wide || w.size < size {
            return None;
        }
        self.write32(f, BAR0, w.pci as u32);
        Some((w.cpu, size))
    }

    /// Замерить BAR памяти `i`: (адрес на шине, размер, 64-битный). Значение BAR
    /// восстанавливается; декодирование функции должно быть выключено. BAR ввода-вывода и
    /// пустой — `None`.
    pub fn size_bar(&self, f: Bdf, i: usize) -> Option<(u64, u64, bool)> {
        let reg = BAR0 + 4 * i;
        let old = self.read32(f, reg);
        if old & 1 != 0 {
            return None;
        }
        let wide = (old >> 1) & 0b11 == 0b10;
        if wide && i + 1 >= BARS {
            return None;
        }
        self.write32(f, reg, u32::MAX);
        let lo = self.read32(f, reg) & !0xf;
        self.write32(f, reg, old);
        let (hi_old, hi) = if wide {
            let hi_old = self.read32(f, reg + 4);
            self.write32(f, reg + 4, u32::MAX);
            let hi = self.read32(f, reg + 4);
            self.write32(f, reg + 4, hi_old);
            (hi_old, hi)
        } else {
            (0, u32::MAX)
        };
        if lo == 0 && (!wide || hi == 0) {
            return None;
        }
        let mask = (u64::from(hi) << 32) | u64::from(lo);
        let size = (!mask).wrapping_add(1);
        let pci = (u64::from(hi_old) << 32) | u64::from(old & !0xf);
        Some((pci, size, wide))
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
