// SPDX-License-Identifier: Apache-2.0
//! GICv2m без фильтра DeviceID. Одно устройство занимает всё окно до
//! отключения его DMA и подтверждённого разбора домена (ADR 117).
#![forbid(unsafe_code)]

use super::{CONFIG, DRIVER_PRIORITY, Driver, LPI_MAX, gicv2::GicV2, irq, kernel_line};
use crate::{mmio::Window, racy::InitCell, smp};
use aid_abi::Error;
use aid_fdt::v2m::{Frame, SIZE};
use core::sync::atomic::{AtomicU32, Ordering};

const TYPER: usize = 0x008;
const SETSPI_NS: u64 = 0x040;
const IIDR: usize = 0xfcc;
static OWNER: AtomicU32 = AtomicU32::new(0);
static FRAME: InitCell<Controller> = InitCell::new();

pub struct Controller {
    frame: Frame,
    first: u32,
    end: u32,
    usable: u32,
    gic: &'static GicV2,
}

fn span(typer: u32, iidr: u32, lines: u32) -> Option<(u32, u32)> {
    // X-Gene и NS2 используют другую кодировку данных сообщения.
    if matches!(iidr, 0x0600_0170 | 0x0000_013f) {
        return None;
    }
    let first = (typer >> 16) & 0x3ff;
    let count = typer & 0x3ff;
    let end = first + count;
    (first >= 32 && count != 0 && end <= lines.min(1020)).then_some((first, end))
}

/// До назначения проводных линий SMMU. Чтение ещё не даёт устройству
/// доступа к окну. Окончательная проверка после публикации линий ядра.
pub fn probe(frame: Frame) -> Result<Controller, &'static str> {
    let irq = irq().ok_or("GIC не готов")?;
    let Driver::V2(gic) = &irq.driver else {
        return Err("нужен GICv2");
    };
    let regs = Window::map(frame.base, SIZE).ok_or("нет окна MSI")?;
    let (first, end) = span(regs.read32(TYPER), regs.read32(IIDR), gic.lines)
        .ok_or("неподдерживаемая геометрия GICv2m")?;
    Ok(Controller {
        frame,
        first,
        end,
        usable: end,
        gic,
    })
}

impl Controller {
    pub fn span(&self) -> core::ops::Range<u32> {
        self.first..self.end
    }

    pub fn reserve(&mut self, line: u32) {
        if self.span().contains(&line) {
            self.usable = self.usable.min(line);
        }
    }

    pub fn publish(self, user: &[u32]) -> Result<(u64, u32, u32, u32), &'static str> {
        let irq = irq().ok_or("GIC не готов")?;
        if self.usable <= self.first
            || self
                .span()
                .any(|line| kernel_line(irq, line) || user.contains(&line))
        {
            return Err("SPI общей страницы занят");
        }
        let report = (
            self.frame.base,
            self.first,
            self.end - self.first,
            (self.usable - self.first).min(LPI_MAX as u32),
        );
        FRAME.set(self).map_err(|_| "повторное окно MSI")?;
        Ok(report)
    }
}

pub fn slot(intid: u32) -> Option<usize> {
    let f = FRAME.get()?;
    (intid < f.end).then_some(intid.checked_sub(f.first)? as usize)
}

pub fn contains(intid: u32) -> bool {
    slot(intid).is_some()
}

pub fn doorbell(controller: u32) -> Option<u64> {
    FRAME
        .get()
        .filter(|f| f.frame.phandle == controller)
        .map(|f| f.frame.base + SETSPI_NS)
}

pub fn owned_by(dev: u32) -> bool {
    dev.checked_add(1)
        .is_some_and(|id| OWNER.load(Ordering::Acquire) == id)
}

pub fn release(dev: u32) {
    if let Some(id) = dev.checked_add(1) {
        let _ = OWNER.compare_exchange(id, 0, Ordering::AcqRel, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy)]
pub struct Vector {
    pub intid: u32,
    pub cpu: usize,
    pub event: u16,
}

#[derive(Clone, Copy)]
struct Route {
    event: u16,
    cpu: u16,
}

pub struct Device {
    ctl: &'static Controller,
    events: u16,
    routes: [Option<Route>; LPI_MAX],
    next: usize,
    failed: bool,
}

impl Device {
    pub fn new(dev: u32, events: u16, cpu: Option<usize>) -> Result<Self, Error> {
        let ctl = FRAME.get().ok_or(Error::NotSupported)?;
        if !(1..=2048).contains(&events) || cpu.is_some_and(|i| ctl.gic.msi_target(i).is_none()) {
            return Err(Error::OutOfRange);
        }
        let id = dev.checked_add(1).ok_or(Error::OutOfRange)?;
        if let Err(other) = OWNER.compare_exchange(0, id, Ordering::AcqRel, Ordering::Acquire)
            && other != id
        {
            return Err(Error::Busy);
        }
        Ok(Self {
            ctl,
            events,
            routes: [None; LPI_MAX],
            next: 0,
            failed: false,
        })
    }

    pub fn failed(&self) -> bool {
        self.failed
    }

    pub fn vectors(&self) -> impl Iterator<Item = Vector> + '_ {
        self.routes.iter().enumerate().filter_map(|(i, slot)| {
            slot.map(|r| Vector {
                intid: self.ctl.first + i as u32,
                cpu: usize::from(r.cpu),
                event: r.event,
            })
        })
    }

    pub fn get(&self, event: u16) -> Option<Vector> {
        self.vectors().find(|r| r.event == event)
    }

    pub fn add(&mut self, event: u16, cpu: Option<usize>) -> Result<Vector, Error> {
        if self.failed {
            return Err(Error::BadState);
        }
        if event >= self.events {
            return Err(Error::OutOfRange);
        }
        if self.get(event).is_some() {
            return Err(Error::AlreadyExists);
        }
        let cap = ((self.ctl.usable - self.ctl.first) as usize).min(self.routes.len());
        let index = self.routes[..cap]
            .iter()
            .position(Option::is_none)
            .ok_or(Error::NoResources)?;
        let g = self.ctl.gic;
        let cpu = match cpu {
            Some(cpu) => cpu,
            None => (0..smp::MAX_CORES)
                .map(|i| (self.next + i) % smp::MAX_CORES)
                .find(|&i| g.msi_target(i).is_some())
                .ok_or(Error::NotSupported)?,
        };
        let mask = g.msi_target(cpu).ok_or(Error::OutOfRange)?;
        let intid = self.ctl.first + index as u32;
        let _config = CONFIG.lock();
        if !g.stop_msi(intid) || !g.target_msi(intid, mask) {
            self.failed = true;
            return Err(Error::BadState);
        }
        g.set_edge(intid, true);
        self.routes[index] = Some(Route {
            event,
            cpu: cpu as u16,
        });
        self.next = (cpu + 1) % smp::MAX_CORES;
        Ok(Vector { intid, cpu, event })
    }

    /// Привязка обработчика уже установлена. Программирование источника
    /// в PCI следует за включением линии.
    pub fn start(&self, intid: u32) -> Result<(), Error> {
        if !self.vectors().any(|v| v.intid == intid) {
            return Err(Error::BadState);
        }
        let _config = CONFIG.lock();
        self.ctl.gic.enable(intid, DRIVER_PRIORITY);
        self.ctl
            .gic
            .msi_enabled(intid)
            .then_some(())
            .ok_or(Error::BadState)
    }

    pub fn route(&mut self, event: u16, cpu: usize) -> Result<(), Error> {
        if self.failed {
            return Err(Error::BadState);
        }
        if event >= self.events {
            return Err(Error::OutOfRange);
        }
        let v = self.get(event).ok_or(Error::NotFound)?;
        let g = self.ctl.gic;
        let mask = g.msi_target(cpu).ok_or(Error::OutOfRange)?;
        if cpu == v.cpu {
            return Ok(());
        }
        let _config = CONFIG.lock();
        if !g.target_msi(v.intid, mask) {
            if !g
                .msi_target(v.cpu)
                .is_some_and(|old| g.target_msi(v.intid, old))
            {
                self.failed = true;
            }
            return Err(Error::BadState);
        }
        self.routes[(v.intid - self.ctl.first) as usize] = Some(Route {
            event,
            cpu: cpu as u16,
        });
        Ok(())
    }

    pub fn discard(&mut self, v: Vector) -> bool {
        if !self.get(v.event).is_some_and(|old| old.intid == v.intid) {
            return false;
        }
        let _config = CONFIG.lock();
        if !self.ctl.gic.stop_msi(v.intid) {
            self.failed = true;
            return false;
        }
        self.routes[(v.intid - self.ctl.first) as usize] = None;
        true
    }

    pub fn remove(self) -> bool {
        let _config = CONFIG.lock();
        let mut ok = !self.failed;
        for v in self.vectors() {
            ok &= self.ctl.gic.stop_msi(v.intid);
        }
        ok
    }
}
